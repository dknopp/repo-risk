"""One ExternalTool for each optional host scanner run.

Only modes that never execute target code are used:
  malcontent   analyze <dir> (source tree and each published artifact)
  betterleaks / gitleaks  dir scan;  trufflehog filesystem --no-verification

These tools are user-installed and unpinned, and run lite when installed, only to keep today's
behaviour until the user's check review (registered decision 3 places malcontent in deep mode).
"""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any

from repo_risk.core import Status
from repo_risk.source.scanners.constants import (
    DEFAULT_OK_CODES,
    DEFAULT_TIMEOUT,
    MALCONTENT_OK,
    MAX_JSON_LINES,
    MAX_OUT,
    MAX_SECRET_FINDINGS,
    SECRETS_FLAGS,
    SECRETS_REPORT,
    SECRETS_REPORT_ARGS,
    STDERR_TAIL,
    VERSION_CHARS,
    VERSION_TIMEOUT,
)
from repo_risk.tools import ExternalTool, License, Results, RunContext, UserInstalled

MALCONTENT = UserInstalled("malcontent", ("mal", "malcontent"))
LEAKS = UserInstalled("betterleaks", ("betterleaks", "gitleaks"))
TRUFFLEHOG = UserInstalled("trufflehog", ("trufflehog",))


def parse_scanner_output(text: str) -> Any:
    """A scanner's stdout as JSON, else as JSON lines, else None."""
    try:
        return json.loads(text) if text.strip() else None
    except ValueError:
        # some tools emit JSON lines
        lines = [line for line in text.splitlines() if line.strip().startswith("{")]
        try:
            return [json.loads(line) for line in lines][:MAX_JSON_LINES] if lines else None
        except ValueError:
            return None


def scanner_version(executable: str, flag: str = "--version") -> str | None:
    """The first line a tool prints for its version flag."""
    try:
        completed = subprocess.run([executable, flag], capture_output=True, timeout=VERSION_TIMEOUT, check=False)
        output = (completed.stdout or completed.stderr).decode("utf-8", "replace")
        return output.strip().splitlines()[0][:VERSION_CHARS]
    except (OSError, subprocess.SubprocessError, IndexError):
        return None


class ScannerRun(ExternalTool):
    """One run of a user-installed scanner: stdout saved under data/scanner_raw and parsed if it is JSON."""

    raw_label: str
    version_flag = "--version"
    ok_codes: tuple[int, ...] = DEFAULT_OK_CODES

    def environment(self, context: RunContext) -> dict[str, str]:
        """Today's inherited environment, credentials included, without colour."""
        return {**os.environ, "NO_COLOR": "1"}

    def timeout(self, context: RunContext) -> int:
        """The configured scanner timeout."""
        return int((context.config.get("scanners") or {}).get("timeout_seconds", DEFAULT_TIMEOUT))

    def report_version(self, executable: Path) -> str | None:
        """The first line of the tool's version output."""
        return scanner_version(str(executable), self.version_flag)

    def prepare(self, context: RunContext, executable: Path, results: Results) -> None:
        """Record the full command, which the timeout and error records keep."""
        results.payload["command"] = [str(word) for word in self.command(context, executable)]

    def parse(self, context: RunContext, completed: subprocess.CompletedProcess[bytes], results: Results) -> None:
        """Save stdout and summarise the run; an unexpected exit code is FAILED."""
        text = completed.stdout.decode("utf-8", "replace")
        raw_output = self.save_raw(context, results, text, f"{self.raw_label}.out", limit=MAX_OUT)
        parsed = parse_scanner_output(text)
        command = results.payload["command"]
        results.payload = {
            "command": [Path(command[0]).name, *command[1:]],
            "exit_code": completed.returncode,
            "raw_output": raw_output,
            "parsed": parsed if parsed is not None and len(json.dumps(parsed)) < MAX_OUT else None,
            "stderr_tail": completed.stderr.decode("utf-8", "replace")[-STDERR_TAIL:],
        }
        if completed.returncode in self.ok_codes:
            results.finish(Status.OK)
            return
        results.errors.append(f"{self.raw_label}: exit code {completed.returncode}")
        results.finish(Status.FAILED)


def scanner_record(results: Results) -> dict[str, Any]:
    """A run's entry in data/scanners.json: the command, the status and what the run produced."""
    payload = dict(results.payload)
    return {"command": payload.pop("command", []), "status": results.status, **payload}


class MalcontentSourceScan(ScannerRun):
    """malcontent over the source tree."""

    ok_codes = MALCONTENT_OK

    def __init__(self, *, name: str = "malcontent-src") -> None:
        super().__init__(name, "malcontent static analysis", license=License.APACHE_2_0, source=MALCONTENT)
        self.raw_label = name

    def skip_reason(self, context: RunContext, payload: dict[str, Any]) -> str | None:
        """The config can turn malcontent off."""
        if (context.config.get("scanners") or {}).get("malcontent") == "off":
            return "malcontent is off in the config"
        return None

    def target(self, context: RunContext) -> Path:
        """The directory analysed."""
        return context.run.src

    def command(self, context: RunContext, executable: Path) -> list[str]:
        """malcontent analyze, with JSON output."""
        return [str(executable), "--format", "json", "analyze", str(self.target(context))]


class MalcontentArtifactsScan(MalcontentSourceScan):
    """malcontent over the published artifacts."""

    def __init__(self) -> None:
        super().__init__(name="malcontent-artifacts")

    def target(self, context: RunContext) -> Path:
        """The downloaded artifacts."""
        return context.run.artifacts

    def report_version(self, executable: Path) -> str | None:
        """None: the source run already asked."""
        return None


class LeaksScan(ScannerRun):
    """betterleaks, or gitleaks, over the source tree; secrets are redacted."""

    raw_label = "secrets"
    version_flag = "version"

    def __init__(self) -> None:
        super().__init__("secrets-leaks", "betterleaks/gitleaks secret scan", license=License.MIT, source=LEAKS)

    def report_path(self, context: RunContext) -> Path:
        """Where the scanner writes its report."""
        return context.run.data_dir / "scanner_raw" / SECRETS_REPORT

    def command(self, context: RunContext, executable: Path) -> list[str]:
        """A directory scan writing a redacted JSON report."""
        report = str(self.report_path(context))
        source_dir = str(context.run.src)
        return [str(executable), "dir", source_dir, *SECRETS_REPORT_ARGS, "--report-path", report, *SECRETS_FLAGS]

    def prepare(self, context: RunContext, executable: Path, results: Results) -> None:
        """Record the command and create the report's directory."""
        super().prepare(context, executable, results)
        self.report_path(context).parent.mkdir(parents=True, exist_ok=True)

    def finalize(self, context: RunContext, results: Results) -> None:
        """Replace `parsed` with the rule, file and line of each finding in the report, if there is one."""
        if results.status in {Status.SKIPPED, Status.NOT_INSTALLED}:
            return
        report = self.report_path(context)
        with contextlib.suppress(OSError, ValueError):
            findings = json.loads(report.read_text(encoding="utf-8"))
            results.payload["parsed"] = [
                {"rule": finding.get("RuleID"), "file": finding.get("File"), "line": finding.get("StartLine")}
                for finding in findings
            ][:MAX_SECRET_FINDINGS]
        if report.is_file():
            results.artifacts.append(report.relative_to(context.run.root).as_posix())


class TrufflehogScan(ScannerRun):
    """trufflehog over the source tree, never verifying secrets online."""

    raw_label = "secrets"

    def __init__(self) -> None:
        super().__init__(
            "secrets-trufflehog", "trufflehog secret scan", license=License.AGPL_3_0_ONLY, source=TRUFFLEHOG
        )

    def command(self, context: RunContext, executable: Path) -> list[str]:
        """A filesystem scan with verification and updates off."""
        source_dir = str(context.run.src)
        return [str(executable), "filesystem", source_dir, "--json", "--no-verification", "--no-update"]
