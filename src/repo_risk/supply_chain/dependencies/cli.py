"""The dependencies collector: inventory a source tree and write data/dependencies.json.

Usage: python -I scripts/dependencies <run_dir>
"""

from __future__ import annotations

from repo_risk.checks import Check, run_check
from repo_risk.core import log, main_guard, run_from_argv


@main_guard
def main() -> None:
    """Inventory the run's source tree with osv-scanner and the project-file readers."""
    run = run_from_argv(__doc__)
    document = run_check(Check.DEPENDENCIES, run).payload
    log(
        f"dependencies: osv-scanner {document['osv_scanner']['status']}, {document['dependency_count']} "
        f"dependencies from {len(document['lockfiles'])} lockfiles; "
        f"{len(document['own_package_candidates'])} own packages"
    )
