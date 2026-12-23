"""What every validator needs to know about the run being checked."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from repo_risk.core.config import load_config
from repo_risk.resources.constants import BASE_CAPS, DIFF_TRAILER_BYTES
from repo_risk.resources.vendored import VENDOR_DIR


@dataclass(frozen=True)
class ValidationContext:
    """One validation of one run directory."""

    run_root: Path
    stage: str
    vendor_dir: Path
    caps: Mapping[str, int]

    @classmethod
    def build(
        cls, run_root: Path, stage: str, *, vendor_dir: Path = VENDOR_DIR, config: Mapping | None = None
    ) -> ValidationContext:
        """The context, with caps that follow the config (the user's unless one is given)."""
        config = load_config() if config is None else config
        diff_cap = 4 * int(config["history"]["max_diff_kb"]) * 1024 + DIFF_TRAILER_BYTES
        return cls(run_root, stage, vendor_dir, {**BASE_CAPS, "commit_diff": diff_cap})
