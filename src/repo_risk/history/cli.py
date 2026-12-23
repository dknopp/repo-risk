"""Checkpoint D data (native engine): commit, tag and history forensics.

Reads the bare clone with read-only git commands and the GitHub API. Signals are
leads for the commit-forensics subagent; git author/committer metadata can be forged,
so metadata anomalies are weak signals and diffs of sensitive changes carry the weight.

Signals produced (each has a public rationale, see PROVENANCE.md):
- commits touching build, CI, install hooks, registry config, governance files,
  .gitattributes, binary files in test/fixture dirs, or agent instruction files
- unverified commits from authors who previously signed (signing regression)
- author/committer mismatch, future dates, author date long before commit date,
  commit dated earlier than its parent
- first-time authors touching sensitive paths
- tags whose commit is on no branch; tags that changed target since Software Heritage
  archived them; default-branch history rewritten since the archive visit (history_tags.py)
- force pushes reported by GitHub's repository activity API

Usage: python -I history.py <run_dir>
"""

from __future__ import annotations

from repo_risk.checks import Check, run_check
from repo_risk.core import main_guard, run_from_argv


@main_guard
def main() -> None:
    """Collect commit, tag and history signals and write data/history.json."""
    run = run_from_argv(__doc__)
    run_check(Check.HISTORY, run)


if __name__ == "__main__":
    main()
