"""Deep mode, analyze tier: run free scanners in hardened containers and summarise them.

Every scanner runs in its own fresh container with the project mounted read-only.
Network is "none" except where a tool must fetch its own data (the full git clone from
github.com, the Grype and Go vulnerability databases, GuardDog's package downloads), and
then only through the allowlist proxy. Where a tool would honour suppression files that
the project controls (.semgrepignore, nosemgrep comments, zizmor.yml, gitleaks:allow,
.poutine.yml), those are disabled, because the project is the thing under review.

  full clone + Betterleaks   secrets across the entire git history (redacted)
  full clone + sigverify     commit signatures checked locally against GitHub-published keys
  Syft + Grype               SBOMs of the source, resolved lockfiles and consumer trees; second vuln matcher
  govulncheck                call-graph reachability of Go vulnerabilities
  malcontent                 capability analysis of the source and consumer trees, and a
                             capability DIFF between the previous and current published release
  capa                       capabilities of bundled executables
  GuardDog                   malware heuristics on the source, the published artifact and the consumer lockfile
  zizmor + poutine           GitHub Actions / CI supply-chain analysis
  Opengrep                   SAST with the open opengrep-rules set
  ScanCode                   file-level license and copyright detection
  scc                        size and complexity

The code-analysis runners live in deep_code.py and the output summarisers in deep_summaries.py.

Usage: python -I deep_scan.py <run_dir>
"""

from __future__ import annotations

from repo_risk.checks import Check, run_check
from repo_risk.core import main_guard, run_from_argv


@main_guard
def main() -> None:
    """Run every enabled deep-mode tool and write data/deep_scan.json."""
    run = run_from_argv(__doc__)
    run_check(Check.DEEP_SCAN, run)


if __name__ == "__main__":
    main()
