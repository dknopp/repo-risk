"""Run optional third-party static scanners if the user installed them.

Only modes that never execute target code are used:
  malcontent   analyze <dir> (source tree and each published artifact)
  betterleaks / gitleaks  dir scan;  trufflehog filesystem --no-verification
Missing tools are reported as "not installed", which makes their coverage
unassessable rather than clean. osv-scanner is not run here: it is a pinned host tool that
the dependencies collector runs with repo-risk's own config (see host_tools.py). GuardDog is
not run here either: it downloads and unpacks every dependency (crafted-archive bugs such as
CVE-2026-22871 make that a sandbox job) and is Docker-only on Windows, so it runs only in the
deep-mode container (deep_code.py).

Usage: python -I scanners.py <run_dir>
"""

from __future__ import annotations

from repo_risk.checks import Check, run_check
from repo_risk.core import log, main_guard, run_from_argv


@main_guard
def main() -> None:
    """Run the installed static scanners and write data/scanners.json."""
    results = run_check(Check.SCANNERS, run_from_argv(__doc__))
    log(f"scanners: installed={results.payload['installed']} missing={results.payload['missing']}")
