"""The single list of repo-risk's checks, and the Tool that implements each."""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from typing import Any

from repo_risk.core import Run, load_config
from repo_risk.history.tool import HistoryTool
from repo_risk.licenses.tool import LicensesTool
from repo_risk.project.contributors.tool import ContributorsTool
from repo_risk.project.health.tool import HealthTool
from repo_risk.project.reputation.tool import ReputationTool
from repo_risk.source.workflows import WorkflowsTool
from repo_risk.tools import Results, RunContext, SelfDefinedTool, Tool


class Check(StrEnum):
    """Every check migrated to the Tool interface, by name.

    A value is the name of the check's data/<value>.json and of its scripts/<value>.py entry point.
    Checks are added here as they migrate (#5 to #9); until then scripts/collect.py still runs them.
    """

    HISTORY = "history"
    WORKFLOWS = "workflows"
    HEALTH = "health"
    REPUTATION = "reputation"
    CONTRIBUTORS = "contributors"
    LICENSES = "licenses"


REGISTRY: dict[Check, Tool] = {
    Check.HISTORY: HistoryTool(),
    Check.WORKFLOWS: WorkflowsTool(),
    Check.HEALTH: HealthTool(),
    Check.REPUTATION: ReputationTool(),
    Check.CONTRIBUTORS: ContributorsTool(),
    Check.LICENSES: LicensesTool(),
}

# Self-defined checks no registered decision allows yet, kept for the user's check review
# history: "Proposed keep" in docs/checks-review.md (Decisions); no registered decision yet
# health: "Proposed keep" in docs/checks-review.md (Decisions); no registered decision yet
# reputation: "Proposed keep" in docs/checks-review.md (packages, reputation, contributors row)
# contributors: "Proposed keep" in docs/checks-review.md (packages, reputation, contributors row)
# licenses: "Proposed" replace (osv-scanner --licenses + ScanCode LicenseDB) in docs/checks-review.md; not decided
PENDING_REVIEW: frozenset[Check] = frozenset(
    {Check.HISTORY, Check.HEALTH, Check.REPUTATION, Check.CONTRIBUTORS, Check.LICENSES}
)


def pending_review(registry: Mapping[Check, Tool] | None = None) -> list[Check]:
    """The self-defined checks in the registry whose decision is None, sorted."""
    registry = REGISTRY if registry is None else registry
    return sorted(
        check for check, tool in registry.items() if isinstance(tool, SelfDefinedTool) and tool.decision is None
    )


def decision_violations(registry: Mapping[Any, Tool], pending: frozenset[Any]) -> list[str]:
    """Problems with the decisions of self-defined checks: unlisted pending ones, and stale pending entries."""
    problems = []
    for check, tool in registry.items():
        if isinstance(tool, SelfDefinedTool) and tool.decision is None and check not in pending:
            problems.append(f"{check}: self-defined with no decision and not in PENDING_REVIEW")
    for check in pending:
        tool = registry.get(check)
        if not isinstance(tool, SelfDefinedTool) or tool.decision is not None:
            problems.append(f"{check}: in PENDING_REVIEW but not a self-defined check without a decision")
    return sorted(problems)


def run_check(check: Check, run: Run, config: Mapping[str, Any] | None = None) -> Results:
    """Run one check, write its data/<check>.json and return its results."""
    context = RunContext(run, load_config() if config is None else config)
    results = REGISTRY[check].run(context)
    results.write(run)
    return results
