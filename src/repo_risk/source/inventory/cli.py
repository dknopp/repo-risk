"""Deterministic inventory of the extracted source tree.

Produces leads (file + line + pattern) for the code-malware and forensics checkpoints.
These are heuristics, not verdicts: a subagent must read the cited lines and judge.

Usage: python -I inventory.py <run_dir>
"""

from __future__ import annotations

from repo_risk.checks import Check, run_check
from repo_risk.core import main_guard, run_from_argv


@main_guard
def main() -> None:
    """Inventory the extracted source tree and write data/inventory.json."""
    run_check(Check.INVENTORY, run_from_argv(__doc__))
