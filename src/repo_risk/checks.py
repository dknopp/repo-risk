"""The single list of repo-risk's checks, and the Tool that implements each."""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from typing import Any

from repo_risk.core import Run, load_config
from repo_risk.deep.resolve.resolver import ResolveTool
from repo_risk.deep.scan.code import CiStep, OpengrepStep, ScancodeStep, SccStep
from repo_risk.deep.scan.collector import DeepScanTool
from repo_risk.deep.scan.history import BetterleaksStep, FullCloneStep, SigverifyStep
from repo_risk.deep.scan.malware import CapaStep, GuarddogStep, MalcontentStep
from repo_risk.deep.scan.sbom import GovulncheckStep, SyftGrypeStep
from repo_risk.history.tool import HistoryTool
from repo_risk.licenses.tool import LicensesTool
from repo_risk.project.contributors.tool import ContributorsTool
from repo_risk.project.health.tool import HealthTool
from repo_risk.project.reputation.tool import ReputationTool
from repo_risk.source.forensics import RepoForensicsTool
from repo_risk.source.inventory import InventoryTool
from repo_risk.source.scanners import ScannersTool
from repo_risk.source.workflows import WorkflowsTool
from repo_risk.supply_chain.dependencies import DependenciesTool
from repo_risk.supply_chain.intel import IntelTool
from repo_risk.supply_chain.packages import PackagesTool
from repo_risk.supply_chain.releases import ReleasesTool
from repo_risk.tools import Results, RunContext, SelfDefinedTool, Tool


class Check(StrEnum):
    """Every check migrated to the Tool interface, by name.

    A value is the name of the check's data/<value>.json and, unless SCRIPT_NAMES says otherwise, of its
    scripts/<value>.py entry point.
    Checks are added here as they migrate (#5 to #9); until then scripts/collect.py still runs them.
    """

    HISTORY = "history"
    WORKFLOWS = "workflows"
    DEPENDENCIES = "dependencies"
    PACKAGES = "packages"
    INTEL = "intel"
    RELEASES = "releases"
    INVENTORY = "inventory"
    SCANNERS = "scanners"
    REPO_FORENSICS = "repo_forensics"
    HEALTH = "health"
    REPUTATION = "reputation"
    CONTRIBUTORS = "contributors"
    LICENSES = "licenses"
    RESOLVE = "resolve"
    DEEP_SCAN = "deep_scan"


class DeepStep(StrEnum):
    """deep_scan's steps, run in this order; each writes keys under deep_scan.json `tools`.

    A step is a Tool but not a check: it has no entry point or data file of its own.
    """

    FULL_CLONE = "full_clone"
    BETTERLEAKS = "betterleaks"
    SIGVERIFY = "sigverify"
    SYFT_GRYPE = "syft_grype"
    GOVULNCHECK = "govulncheck"
    MALCONTENT = "malcontent"
    CAPA = "capa"
    GUARDDOG = "guarddog"
    CI = "ci"
    OPENGREP = "opengrep"
    SCANCODE = "scancode"
    SCC = "scc"


DEEP_STEPS: dict[DeepStep, Tool] = {
    DeepStep.FULL_CLONE: FullCloneStep(),
    DeepStep.BETTERLEAKS: BetterleaksStep(),
    DeepStep.SIGVERIFY: SigverifyStep(),
    DeepStep.SYFT_GRYPE: SyftGrypeStep(),
    DeepStep.GOVULNCHECK: GovulncheckStep(),
    DeepStep.MALCONTENT: MalcontentStep(),
    DeepStep.CAPA: CapaStep(),
    DeepStep.GUARDDOG: GuarddogStep(),
    DeepStep.CI: CiStep(),
    DeepStep.OPENGREP: OpengrepStep(),
    DeepStep.SCANCODE: ScancodeStep(),
    DeepStep.SCC: SccStep(),
}

REGISTRY: dict[Check, Tool] = {
    Check.HISTORY: HistoryTool(),
    Check.WORKFLOWS: WorkflowsTool(),
    Check.DEPENDENCIES: DependenciesTool(),
    Check.PACKAGES: PackagesTool(),
    Check.INTEL: IntelTool(),
    Check.RELEASES: ReleasesTool(),
    Check.INVENTORY: InventoryTool(),
    Check.SCANNERS: ScannersTool(),
    Check.REPO_FORENSICS: RepoForensicsTool(),
    Check.HEALTH: HealthTool(),
    Check.REPUTATION: ReputationTool(),
    Check.CONTRIBUTORS: ContributorsTool(),
    Check.LICENSES: LicensesTool(),
    Check.RESOLVE: ResolveTool(),
    Check.DEEP_SCAN: DeepScanTool(DEEP_STEPS),
}

# checks whose scripts/<name>.py differs from the data file name
SCRIPT_NAMES: dict[Check, str] = {Check.REPO_FORENSICS: "forensics_adapter"}

# Self-defined checks no registered decision allows yet, kept for the user's check review
# history: "Proposed keep" in docs/checks-review.md (Decisions); no registered decision yet
# packages, intel and releases also finish ok when every lookup failed (see their `errors`): the review should
# decide when they are unassessable
# inventory: "Proposed: replace with YARA-X" there; no registered decision yet
# health: "Proposed keep" in docs/checks-review.md (Decisions); no registered decision yet
# reputation: "Proposed keep" in docs/checks-review.md (packages, reputation, contributors row)
# contributors: "Proposed keep" in docs/checks-review.md (packages, reputation, contributors row)
# licenses: "Proposed" replace (osv-scanner --licenses + ScanCode LicenseDB) in docs/checks-review.md; not decided
# resolve, deep_scan and sigverify: repo-risk's own orchestration and signature check, only "Proposed" there
PENDING_REVIEW: frozenset[Check | DeepStep] = frozenset(
    {
        Check.HISTORY,
        Check.PACKAGES,
        Check.INTEL,
        Check.RELEASES,
        Check.INVENTORY,
        Check.HEALTH,
        Check.REPUTATION,
        Check.CONTRIBUTORS,
        Check.LICENSES,
        Check.RESOLVE,
        Check.DEEP_SCAN,
        DeepStep.SIGVERIFY,
    }
)


def script_name(check: Check) -> str:
    """The scripts/<name>.py that runs the check, when that differs from the data file name."""
    return SCRIPT_NAMES.get(check, check.value)


def all_tools() -> dict[Check | DeepStep, Tool]:
    """Every registered Tool: the checks, then the deep_scan steps."""
    return {**REGISTRY, **DEEP_STEPS}


def pending_review(registry: Mapping[Any, Tool] | None = None) -> list[Check | DeepStep]:
    """The self-defined checks and steps in the registry (default: all_tools()) whose decision is None, sorted."""
    registry = all_tools() if registry is None else registry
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
