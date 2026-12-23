"""Checkpoint E data: project stability and governance.

Repo metadata, OpenSSF Scorecard, release cadence, commit activity, bus factor,
issue responsiveness, funding, security policy, end-of-life data, and the composite
"xz precondition" (concentrated maintainership + declining activity + a fast-rising
newcomer), which is a review trigger, not an accusation.

Usage: python -I health.py <run_dir>
"""

from __future__ import annotations

from repo_risk.checks import Check, run_check
from repo_risk.core import log, main_guard, run_from_argv


@main_guard
def main() -> None:
    """Collect stability and governance data and write data/health.json."""
    run = run_from_argv(__doc__)
    payload = run_check(Check.HEALTH, run).payload
    log(
        f"health: scorecard={(payload['scorecard'] or {}).get('score')}, "
        f"bus_factor_12m={(payload['activity'] or {}).get('bus_factor_12m')}"
    )
