"""The repo_forensics check: an optional, user-installed alexgreensh/repo-forensics."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from repo_risk.core import Status
from repo_risk.source.forensics.constants import (
    COMPLETED_EXIT_CODES,
    DEFAULT_TIMEOUT,
    EXIT_MEANINGS,
    LICENSE_NOTICE,
    NATIVE,
    NO_BASH_DETAIL,
    NOT_FOUND_DETAIL,
    PROGRAM_WORDS,
    RAW_FILE,
    REQUIRED,
    SCRIPT_NAME,
    STDERR_TAIL,
    TEXT_EXCERPT_CHARS,
)
from repo_risk.source.forensics.locate import find_bash, find_install
from repo_risk.tools import (
    CollectorSpec,
    CollectStage,
    ExternalTool,
    License,
    Results,
    RunContext,
    ToolUnavailableError,
    UserInstalled,
)


def parse_forensics_output(text: str) -> Any:
    """The JSON in repo-forensics' output, from the first "{", or None."""
    start = text.find("{")
    if start < 0:
        return None
    try:
        return json.loads(text[start:])
    except ValueError:
        return None


def _settings(context: RunContext) -> dict[str, Any]:
    return context.config.get("repo_forensics") or {}


class RepoForensicsTool(ExternalTool):
    """alexgreensh/repo-forensics (PolyForm Noncommercial 1.0.0), when the user installed it.

    repo-risk does not bundle, copy or install it. It invokes the user's copy on the already-extracted
    source tree, with no credentials in the environment, and never with any option that executes target
    code. Its findings are recorded as an additional, separately attributed source. It is unpinned and
    lite-if-installed only to keep today's behaviour until the user's check review.
    """

    collector = CollectorSpec(CollectStage.SCAN)

    def __init__(self) -> None:
        super().__init__(
            "repo_forensics",
            "Optional third-party git and source forensics (repo-forensics), user-installed",
            license=License.POLYFORM_NONCOMMERCIAL_1_0_0,
            source=UserInstalled("repo-forensics", (SCRIPT_NAME, "repo-forensics")),
        )

    def initial_payload(self, context: RunContext) -> dict[str, Any]:
        """The engine mode and, unless turned off, the licence notice."""
        show = _settings(context).get("show_license_notice", True)
        return {
            "mode": context.config.get("forensics_engine", "auto"),
            "license_notice": LICENSE_NOTICE if show else None,
        }

    def skip_reason(self, context: RunContext, payload: dict[str, Any]) -> str | None:
        """Never run when the engine is native."""
        return "forensics_engine is native" if payload["mode"] == NATIVE else None

    def locate(self, context: RunContext) -> Path:
        """The configured or installed entry point."""
        script = find_install(context.config)
        if not script:
            raise ToolUnavailableError(NOT_FOUND_DETAIL)
        return Path(script)

    def report_version(self, executable: Path) -> str | None:
        """None: the user's script is never run just for a version."""
        return None

    def timeout(self, context: RunContext) -> int:
        """The configured repo-forensics timeout."""
        return int(_settings(context).get("timeout_seconds", DEFAULT_TIMEOUT))

    def command(self, context: RunContext, executable: Path) -> list[str]:
        """The script on the source tree with JSON output, through bash for a .sh script."""
        script = str(executable)
        if script.endswith(".sh"):
            bash = find_bash()
            if not bash:
                raise FileNotFoundError(NO_BASH_DETAIL)
            command = [bash, script.replace("\\", "/"), context.run.src.as_posix(), "--format", "json"]
        else:
            command = [script, str(context.run.src), "--format", "json"]
        if _settings(context).get("offline", True):
            command.append("--offline")
        return command

    def prepare(self, context: RunContext, executable: Path, results: Results) -> None:
        """Record the command, with names instead of the program paths, and where it is installed."""
        command = self.command(context, executable)
        results.payload["command"] = [
            Path(word).name if index < PROGRAM_WORDS else word for index, word in enumerate(command)
        ]
        results.payload["install_path"] = str(executable)

    def parse(self, context: RunContext, completed: subprocess.CompletedProcess[bytes], results: Results) -> None:
        """Save the output and record the exit code, the parsed JSON or a text excerpt."""
        text = completed.stdout.decode("utf-8", "replace")
        raw_output = self.save_raw(context, results, text, RAW_FILE)
        parsed = parse_forensics_output(text)
        results.payload |= {
            "exit_code": completed.returncode,
            "exit_meaning": EXIT_MEANINGS.get(completed.returncode),
            "parsed": parsed,
            "raw_output": raw_output,
            "text_excerpt": None if parsed else text[:TEXT_EXCERPT_CHARS],
            "stderr_tail": completed.stderr.decode("utf-8", "replace")[-STDERR_TAIL:],
        }
        if completed.returncode in COMPLETED_EXIT_CODES:
            results.finish(Status.OK)
            return
        results.errors.append(f"repo-forensics: exit code {completed.returncode}")
        results.finish(Status.FAILED)

    def finalize(self, context: RunContext, results: Results) -> None:
        """The record's long-standing statuses and keys: disabled, not_installed/required_missing, detail."""
        payload = results.payload
        if results.status == Status.SKIPPED:
            payload.pop("reason", None)
            results.finish(Status.DISABLED)
        elif results.status == Status.NOT_INSTALLED:
            payload.pop("reason", None)
            payload["detail"] = NOT_FOUND_DETAIL
            results.finish(Status.REQUIRED_MISSING if payload["mode"] == REQUIRED else Status.NOT_FOUND)
        elif results.status == Status.ERROR:
            payload["detail"] = payload.pop("error")
