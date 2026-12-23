"""The scanners check: whichever optional host scanners are installed, merged into one record."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from repo_risk.core import Status
from repo_risk.source.scanners.programs import (
    LeaksScan,
    MalcontentArtifactsScan,
    MalcontentSourceScan,
    TrufflehogScan,
    scanner_record,
)
from repo_risk.tools import CollectorSpec, CollectStage, Results, RunContext, ToolGroup
from repo_risk.tools.results import UNASSESSABLE

# member statuses meaning the member did not run
DID_NOT_RUN = frozenset({Status.SKIPPED, Status.NOT_INSTALLED})


class ScannersTool(ToolGroup):
    """Optional host-installed static scanners.

    Missing tools are reported as "not installed", which makes their coverage unassessable rather than
    clean. osv-scanner is not run here: it is a pinned host tool that the dependencies collector runs.
    GuardDog is not run here either: it downloads and unpacks every dependency, so it runs only in the
    deep-mode container.

    Lite only: deep mode does not run this check (deep_scan runs the containerised scanners instead).
    The member tools are unpinned and lite-if-installed only to keep today's behaviour until the user's
    check review (registered decision 3 places malcontent in deep mode).
    """

    collector = CollectorSpec(CollectStage.SCAN)

    def __init__(self) -> None:
        self.malcontent_source = MalcontentSourceScan()
        self.malcontent_artifacts = MalcontentArtifactsScan()
        self.leaks = LeaksScan()
        self.trufflehog = TrufflehogScan()
        super().__init__(
            "scanners",
            "Optional host-installed static scanners (malcontent, betterleaks/gitleaks or trufflehog), never "
            "executing target code",
            members=(self.malcontent_source, self.malcontent_artifacts, self.leaks, self.trufflehog),
        )

    def run(self, context: RunContext) -> Results:
        """Run the installed scanners; NOT_INSTALLED when none is, FAILED when one that ran failed."""
        results = Results(check=self.name, tool=self.program)
        ran: list[Results] = []
        tools = {"malcontent": self._malcontent(context, ran)}
        if (context.config.get("scanners") or {}).get("secrets") != "off":
            tools["secrets"] = self._secrets(context, ran)
        installed = [name for name, tool in tools.items() if tool.get("status") != Status.NOT_INSTALLED]
        missing = [name for name, tool in tools.items() if tool.get("status") == Status.NOT_INSTALLED]
        results.payload = {"tools": tools, "installed": installed, "missing": missing}
        for member in ran:
            results.artifacts += [path for path in member.artifacts if path not in results.artifacts]
            results.errors += member.errors
        results.errors += [f"not installed: {name}" for name in missing]
        if not installed:
            return results.finish(Status.NOT_INSTALLED)
        failed = any(member.status in UNASSESSABLE for member in ran)
        return results.finish(Status.FAILED if failed else Status.OK)

    def _malcontent(self, context: RunContext, ran: list[Results]) -> dict[str, Any]:
        source = self.malcontent_source.run(context)
        if source.status in DID_NOT_RUN:
            return {"status": Status.NOT_INSTALLED}
        ran.append(source)
        runs = {"source": scanner_record(source)}
        artifacts = context.run.artifacts
        if artifacts.is_dir() and any(artifacts.iterdir()):
            scan = self.malcontent_artifacts.run(context)
            if scan.status not in DID_NOT_RUN:
                ran.append(scan)
                runs["artifacts"] = scanner_record(scan)
        return {"version": source.tool_version, "results": runs}

    def _secrets(self, context: RunContext, ran: list[Results]) -> dict[str, Any]:
        leaks = self.leaks.run(context)
        if leaks.status not in DID_NOT_RUN:
            ran.append(leaks)
            command = leaks.payload.get("command")
            name = Path(command[0]).name if command else leaks.tool
            return {"tool": name, "version": leaks.tool_version, "result": scanner_record(leaks)}
        trufflehog = self.trufflehog.run(context)
        if trufflehog.status not in DID_NOT_RUN:
            ran.append(trufflehog)
            return {"tool": "trufflehog", "version": trufflehog.tool_version, "result": scanner_record(trufflehog)}
        return {"status": Status.NOT_INSTALLED}
