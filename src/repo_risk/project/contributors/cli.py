"""Checkpoint G data: contributor and maintainer governance signals from public GitHub data.

Behaviour, not identity. Collects only what assesses project risk (data minimisation):
account age at first contribution, public footprint, activity outside the project,
signing keys, public org membership, what the account changed here, and whether the
account still exists. It does NOT collect bios, locations, emails, social handles,
and never contacts LinkedIn or other people-search sites.

Usage: python -I contributors.py <run_dir>
"""

from __future__ import annotations

from repo_risk.checks import Check, run_check
from repo_risk.core import log, main_guard, run_from_argv


@main_guard
def main() -> None:
    """Profile the project's significant contributors and write data/contributors.json."""
    run = run_from_argv(__doc__)
    rows = run_check(Check.CONTRIBUTORS, run).payload["profiles"]
    log(f"contributors: {len(rows)} profiles, {sum(1 for row in rows if row['flags'])} with flags")
