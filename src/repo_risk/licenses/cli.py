"""Checkpoint B data: license of the project and of every dependency, classified for commercial use.

Dependency licenses come from deps.dev (SPDX expressions). The project license comes
from GitHub's detection, the license files in the tree, and the package manifests.
Classification is a deterministic table; the dependencies subagent interprets it.
This is not legal advice and the report says so.

Usage: python -I licenses.py <run_dir>
"""

from __future__ import annotations

from repo_risk.checks import Check, run_check
from repo_risk.core import log, main_guard, run_from_argv


@main_guard
def main() -> None:
    """Classify the project's and dependencies' licenses and write data/licenses.json."""
    run = run_from_argv(__doc__)
    payload = run_check(Check.LICENSES, run).payload
    project = payload["project"]
    log(
        f"licenses: project {project['spdx']} ({project['category']}); "
        f"deps by category {payload['dependency_category_counts']}"
    )
