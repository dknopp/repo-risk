"""The workflows check: GitHub Actions workflow risk, from zizmor run offline."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from repo_risk.core import Status, walk_files
from repo_risk.source.workflows.constants import (
    FINDINGS_EXIT_CODES,
    OFFLINE_NOTE,
    STDERR_TAIL,
    WORKFLOW_FILE,
    ZIZMOR_ARGS,
)
from repo_risk.source.workflows.zizmor_report import relative_path, summarise_zizmor, to_findings, worst_severity
from repo_risk.tools import (
    CollectorSpec,
    CollectStage,
    ExternalTool,
    License,
    Results,
    RunContext,
    ToolUnavailableError,
    UvLockPackage,
)
from repo_risk.tools.base import credential_free_environment

ZIZMOR = UvLockPackage("zizmor")


def find_zizmor() -> str | None:
    """The zizmor executable installed beside this interpreter (the repo-risk venv), never one from PATH."""
    try:
        return str(ZIZMOR.locate())
    except ToolUnavailableError:
        return None


def zizmor_env() -> dict[str, str]:
    """The current environment without anything that looks like a credential, with zizmor kept offline."""
    return credential_free_environment() | {"NO_COLOR": "1", "ZIZMOR_OFFLINE": "true"}


class WorkflowsTool(ExternalTool):
    """zizmor over the project's workflow, action and Dependabot files, offline and with no token."""

    collector = CollectorSpec(CollectStage.SOURCE)

    def __init__(self) -> None:
        super().__init__(
            "workflows",
            "GitHub Actions workflow risk, from zizmor run offline",
            long_running=False,
            requires_sandbox=False,
            license=License.MIT,
            source=ZIZMOR,
        )

    def initial_payload(self, context: RunContext) -> dict[str, Any]:
        """The engine and the workflow files found in the source tree."""
        src = context.run.src
        files = sorted(rel for rel in walk_files(src) if WORKFLOW_FILE.match(rel)) if src.is_dir() else []
        return {"engine": "zizmor", "workflow_files": files}

    def skip_reason(self, context: RunContext, payload: dict[str, Any]) -> str | None:
        """Nothing to audit without GitHub Actions files."""
        return None if payload["workflow_files"] else "no GitHub Actions files"

    def environment(self, context: RunContext) -> dict[str, str]:
        """No credentials, and zizmor forced offline."""
        return zizmor_env()

    def command(self, context: RunContext, executable: Path) -> list[str]:
        """zizmor over the whole source tree."""
        return [str(executable), *ZIZMOR_ARGS, str(context.run.src)]

    def parse(self, context: RunContext, completed: subprocess.CompletedProcess[bytes], results: Results) -> None:
        """Save the raw JSON, then summarise it; bad JSON or an unexpected exit code is FAILED."""
        stdout_text = completed.stdout.decode("utf-8", "replace")
        raw_output = self.save_raw(context, results, stdout_text, "zizmor.json")
        results.payload |= {
            "exit_code": completed.returncode,
            "raw_output": raw_output,
            "stderr_tail": completed.stderr.decode("utf-8", "replace")[-STDERR_TAIL:],
        }
        try:
            report = json.loads(stdout_text) if stdout_text.strip() else []
        except ValueError:
            report = None
        if report is None:
            results.errors.append("zizmor output is not JSON")
            results.finish(Status.FAILED)
            return
        if not (completed.returncode == 0 or completed.returncode in FINDINGS_EXIT_CODES):
            results.errors.append(f"zizmor failed: exit code {completed.returncode}")
            results.finish(Status.FAILED)
            return
        summary = summarise_zizmor(report)
        for finding in summary["findings"]:
            finding["file"] = relative_path(finding["file"], context.run.src)
        results.payload |= summary
        results.payload["worst_severity"] = worst_severity(summary["by_severity"])
        results.findings = to_findings(summary["findings"])
        results.finish(Status.OK)

    def finalize(self, context: RunContext, results: Results) -> None:
        """`version` whenever zizmor was found (as before the envelope), and the offline note always."""
        if results.status not in {Status.SKIPPED, Status.NOT_INSTALLED}:
            results.payload["version"] = results.tool_version
        results.payload["notes"] = OFFLINE_NOTE
