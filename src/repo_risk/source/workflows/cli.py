"""Checkpoint D/C data: GitHub Actions workflow risk, from zizmor.

zizmor (MIT) is a locked dependency of repo-risk (pyproject.toml, uv.lock, hash-verified), installed
next to the Python interpreter that runs this script. It reads the workflow, action and Dependabot
files as data and never runs them. It always runs with --offline and with no token in its
environment. The project's own zizmor config and inline ignores are disabled, because the project
is the thing under review.

If zizmor cannot be found, the check is recorded as "not installed", which makes CI coverage
unassessable rather than clean.

Usage: python -I workflows.py <run_dir>
"""

from __future__ import annotations

from repo_risk.checks import Check, run_check
from repo_risk.core import log, main_guard, run_from_argv


@main_guard
def main() -> None:
    """Analyse the project's GitHub Actions files with zizmor and write data/workflows.json."""
    run = run_from_argv(__doc__)
    results = run_check(Check.WORKFLOWS, run)
    log(
        f"workflows: {len(results.payload['workflow_files'])} files, zizmor {results.status}, "
        f"worst={results.payload.get('worst_severity')}"
    )
