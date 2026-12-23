"""How collect runs a check: each collector tool declares its stage and timeout once, on its class.

Not to be confused with repo_risk.handoff.stages.Stage, which names what a validation hand-off covers.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum

DEFAULT_COLLECT_TIMEOUT = 3600


class CollectStage(IntEnum):
    """Collect's stages, run in this order; the checks of one stage run in parallel."""

    SOURCE = 1  # reads only the fetched source and history
    PROJECT = 2  # the project's packages and health; reads dependencies.json and repo.json
    RESOLVE = 3  # deep only: sandboxed dependency trees, before the INTEL stage reads them
    INTEL = 4  # advisories, licenses, releases, contributors, reputation
    SCAN = 5  # scanners and repo-forensics, last


@dataclass(frozen=True)
class CollectorSpec:
    """One check's place in collect's plan.

    `replaces` lists the check values this (deep) collector stands in for: they don't run in deep mode.
    """

    stage: CollectStage
    timeout: int = DEFAULT_COLLECT_TIMEOUT
    replaces: tuple[str, ...] = ()
