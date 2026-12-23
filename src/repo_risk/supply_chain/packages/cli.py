"""Identify the packages this repository publishes and fetch deps.dev project data.

- deps.dev project record (Scorecard, license, OSS-Fuzz) for github.com/<owner>/<repo>
- packages deps.dev links to the repo, merged with manifest candidates; a candidate whose
  registry metadata points at a different repo is kept but marked unconfirmed
- for each own package's latest version, the resolved dependency graph from deps.dev
  (used when the repo has no lockfile; nothing is resolved locally)

Usage: python -I packages.py <run_dir>
"""

from __future__ import annotations

from repo_risk.checks import Check, run_check
from repo_risk.core import log, main_guard, run_from_argv


@main_guard
def main() -> None:
    """Identify the project's own packages and write data/packages.json."""
    run = run_from_argv(__doc__)
    report = run_check(Check.PACKAGES, run).payload
    log(
        f"packages: {len(report['own_packages'])} own packages; "
        f"{len(report['resolved_graph_dependencies'])} graph dependencies from deps.dev"
    )
