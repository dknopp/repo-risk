"""The dependencies check: the pinned osv-scanner plus the project's own packages and build/install hooks."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any

from repo_risk.core import Status
from repo_risk.supply_chain.dependencies.collector import document_from_report
from repo_risk.supply_chain.dependencies.constants import DEFAULT_TIMEOUT, OSV_SCANNER, TREE_LABEL
from repo_risk.supply_chain.dependencies.sources import empty_config, osv_command, osv_record, tree_targets
from repo_risk.tools import (
    CollectorSpec,
    CollectStage,
    ExternalTool,
    HostToolsEntry,
    License,
    Results,
    RunContext,
    host_tools,
)


def ensure_host_tool(name: str) -> Path:
    """host_tools.ensure, looked up when called."""
    return host_tools.ensure(name)


OSV_SCANNER_SOURCE = HostToolsEntry(OSV_SCANNER, ensure=ensure_host_tool)


def outcome_record(results: Results) -> dict[str, Any]:
    """The osv_scanner record of a run the ExternalTool template finished without parsing any output."""
    record: dict[str, Any] = {"status": results.status}
    if results.status == Status.SKIPPED:
        record["reason"] = results.payload["reason"]
    elif results.status == Status.NOT_INSTALLED:
        record["error"] = results.payload["reason"]
    elif results.status == Status.ERROR:
        record["error"] = results.payload["error"]
    return record


class DependenciesTool(ExternalTool):
    """Dependency inventory from osv-scanner, run so the scanned project cannot change what it reports.

    Allowed by the registered decisions "repo-risk inventories dependencies with osv-scanner" and
    "repo-risk dependencies package design", which also cover the hand-written own-package and hook
    readers. osv-scanner inherits the whole environment.
    """

    collector = CollectorSpec(CollectStage.SOURCE)

    def __init__(self) -> None:
        super().__init__(
            "dependencies",
            "Dependency inventory from the pinned osv-scanner, plus the project's own packages and build/install hooks",
            license=License.APACHE_2_0,
            source=OSV_SCANNER_SOURCE,
        )

    def skip_reason(self, context: RunContext, payload: dict[str, Any]) -> str | None:
        """Nothing to scan without a source tree."""
        return None if context.run.src.is_dir() else "no source tree"

    def timeout(self, context: RunContext) -> int:
        """The configured osv-scanner timeout."""
        return int(context.config.get("osv_scanner_timeout_seconds", DEFAULT_TIMEOUT))

    def environment(self, context: RunContext) -> dict[str, str]:
        """The inherited environment, as osv-scanner has always had."""
        return dict(os.environ)

    def command(self, context: RunContext, executable: Path) -> list[str]:
        """osv-scanner over the whole source tree, with an empty config of ours."""
        return osv_command(executable, empty_config(context.run), tree_targets(context.run))

    def parse(self, context: RunContext, completed: subprocess.CompletedProcess[bytes], results: Results) -> None:
        """Save the raw JSON and build the document from the run record and report."""
        record = osv_record(context.run, completed, TREE_LABEL)
        report = record.pop("report", None)
        results.artifacts.append(record["raw_output"])
        if record["status"] != Status.OK:
            results.errors.append(f"osv-scanner failed: exit code {completed.returncode}")
        results.payload = document_from_report(context.run, record, report)
        results.finish(record["status"])

    def finalize(self, context: RunContext, results: Results) -> None:
        """A run that was skipped or never produced output still writes the whole document."""
        if "osv_scanner" not in results.payload:
            results.payload = document_from_report(context.run, outcome_record(results), None)
