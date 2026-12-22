"""Run optional third-party static scanners if the user installed them.

Only modes that never execute target code are used:
  malcontent   analyze <dir> (source tree and each published artifact)
  betterleaks / gitleaks  dir scan;  trufflehog filesystem --no-verification
Missing tools are reported as "not installed", which makes their coverage
unassessable rather than clean. osv-scanner is not run here: it is a pinned host tool that
the dependencies collector runs with repo-risk's own config (see host_tools.py). GuardDog is
not run here either: it downloads and unpacks every dependency (crafted-archive bugs such as
CVE-2026-22871 make that a sandbox job) and is Docker-only on Windows, so it runs only in the
deep-mode container (deep_code.py).

Usage: python -I scanners.py <run_dir>
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import Run, Status, load_config, log, main_guard, run_from_argv  # noqa: E402

MAX_OUT = 3 << 20
# malcontent exits 2 when it found something it rates high risk
MALCONTENT_OK = (0, 1, 2)
SECRETS_REPORT_ARGS = ["--report-format", "json"]
SECRETS_FLAGS = ["--no-banner", "--exit-code", "0", "--redact"]


def _parse(text: str) -> Any:
    try:
        return json.loads(text) if text.strip() else None
    except ValueError:
        # some tools emit JSON lines
        lines = [line for line in text.splitlines() if line.strip().startswith("{")]
        try:
            return [json.loads(line) for line in lines][:2000] if lines else None
        except ValueError:
            return None


def run_tool(command: list, run: Run, name: str, timeout: int, ok_codes: tuple[int, ...] = (0, 1)) -> dict:
    """Run an installed scanner, save its stdout under data/scanner_raw and parse it as JSON if it is JSON."""
    command = [str(word) for word in command]
    raw_dir = run.data_dir / "scanner_raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            timeout=timeout,
            cwd=run.tmp_dir,
            env={**os.environ, "NO_COLOR": "1"},
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"command": command, "status": Status.TIMEOUT}
    except OSError as error:
        return {"command": command, "status": Status.ERROR, "error": str(error)}
    stdout_text = completed.stdout.decode("utf-8", "replace")
    raw_output = raw_dir / f"{name}.out"
    raw_output.write_text(stdout_text[:MAX_OUT], encoding="utf-8")
    parsed = _parse(stdout_text)
    return {
        "command": [Path(command[0]).name, *command[1:]],
        "status": Status.OK if completed.returncode in ok_codes else Status.FAILED,
        "exit_code": completed.returncode,
        "raw_output": raw_output.relative_to(run.root).as_posix(),
        "parsed": parsed if parsed is not None and len(json.dumps(parsed)) < MAX_OUT else None,
        "stderr_tail": completed.stderr.decode("utf-8", "replace")[-1500:],
    }


def version(executable: str, flag: str = "--version") -> str | None:
    """The first line a tool prints for its version flag."""
    try:
        completed = subprocess.run([executable, flag], capture_output=True, timeout=30, check=False)
        return (completed.stdout or completed.stderr).decode("utf-8", "replace").strip().splitlines()[0][:120]
    except (OSError, subprocess.SubprocessError, IndexError):
        return None


def _malcontent(run: Run, config: dict, timeout: int) -> dict:
    executable = shutil.which("mal") or shutil.which("malcontent")
    if not executable or config.get("malcontent") == "off":
        return {"status": Status.NOT_INSTALLED}
    results = {
        "source": run_tool(
            [executable, "--format", "json", "analyze", run.src], run, "malcontent-src", timeout, ok_codes=MALCONTENT_OK
        )
    }
    artifacts = Path(run.artifacts)
    if artifacts.is_dir() and any(artifacts.iterdir()):
        results["artifacts"] = run_tool(
            [executable, "--format", "json", "analyze", artifacts],
            run,
            "malcontent-artifacts",
            timeout,
            ok_codes=MALCONTENT_OK,
        )
    return {"version": version(executable), "results": results}


def _secrets(run: Run, timeout: int) -> dict:
    leaks = shutil.which("betterleaks") or shutil.which("gitleaks")
    trufflehog = shutil.which("trufflehog")
    if leaks:
        report = run.data_dir / "scanner_raw" / "secrets.json"
        report.parent.mkdir(parents=True, exist_ok=True)
        command = [leaks, "dir", run.src, *SECRETS_REPORT_ARGS, "--report-path", report, *SECRETS_FLAGS]
        leak_scan = run_tool(command, run, "secrets", timeout)
        with contextlib.suppress(OSError, ValueError):
            findings = json.loads(report.read_text(encoding="utf-8"))
            leak_scan["parsed"] = [
                {"rule": finding.get("RuleID"), "file": finding.get("File"), "line": finding.get("StartLine")}
                for finding in findings
            ][:500]
        return {"tool": Path(leaks).name, "version": version(leaks, "version"), "result": leak_scan}
    if trufflehog:
        command = [trufflehog, "filesystem", run.src, "--json", "--no-verification", "--no-update"]
        return {
            "tool": "trufflehog",
            "version": version(trufflehog),
            "result": run_tool(command, run, "secrets", timeout),
        }
    return {"status": Status.NOT_INSTALLED}


@main_guard
def main() -> None:
    """Run the installed static scanners and write data/scanners.json."""
    run = run_from_argv(__doc__)
    config = load_config()["scanners"]
    timeout = int(config.get("timeout_seconds", 900))
    tools = {"malcontent": _malcontent(run, config, timeout)}
    if config.get("secrets") != "off":
        tools["secrets"] = _secrets(run, timeout)
    scanners_report: dict = {"tools": tools}
    scanners_report["installed"] = [name for name, tool in tools.items() if tool.get("status") != Status.NOT_INSTALLED]
    scanners_report["missing"] = [name for name, tool in tools.items() if tool.get("status") == Status.NOT_INSTALLED]
    run.write("scanners.json", scanners_report)
    log(f"scanners: installed={scanners_report['installed']} missing={scanners_report['missing']}")


if __name__ == "__main__":
    main()
