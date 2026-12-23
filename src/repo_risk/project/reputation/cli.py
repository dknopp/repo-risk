"""Checkpoint F data: online reports and discussion, from sources whose terms allow API use.

- Hacker News via the Algolia search API (stories and comments)
- Stack Exchange API (Stack Overflow, Information Security)
- GitHub issue search inside the repo for security / compromise / abandonment terms
- optional Brave Search API (if BRAVE_API_KEY is set), including site:reddit.com

Reddit's own API is not used (pre-approval required since Nov 2025); Reddit coverage
comes from the reputation subagent's web search or Brave. Nothing is scraped.

Usage: python -I reputation.py <run_dir>
"""

from __future__ import annotations

from repo_risk.checks import Check, run_check
from repo_risk.core import Status, log, main_guard, run_from_argv


@main_guard
def main() -> None:
    """Collect online reports and discussion about the project and write data/reputation.json."""
    run = run_from_argv(__doc__)
    results = run_check(Check.REPUTATION, run)
    if results.status == Status.DISABLED:
        return
    reputation = results.payload
    log(
        f"reputation: HN {len(reputation['hacker_news'])}, SE {len(reputation['stack_exchange'])}, "
        f"issues {len(reputation['github_issues'])}, brave {len(reputation['brave'])}"
    )
