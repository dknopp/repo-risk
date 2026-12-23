"""Phase 0: resolve the target and fetch it as inert data.

- Source: the codeload tar.gz of one commit, extracted with safe_extract (no symlinks,
  no traversal, no executable bits). Nothing in it is ever run.
- History: an optional bare, blobless clone made with hooks, LFS, submodules, credential
  helpers and user/system git config all disabled. A bare clone has no working tree,
  so checkout-time attacks (e.g. CVE-2024-32002 class) do not apply.

Usage: python -I acquire.py <github-url|owner/repo> [--ref REF] [--run-dir DIR]
Prints the run directory as JSON on stdout.
"""

from __future__ import annotations

import argparse
import json

from repo_risk.pipeline.acquire import acquire


def main() -> None:
    """Resolve the target, fetch its source and history, and print the run directory as JSON."""
    parser = argparse.ArgumentParser()
    parser.add_argument("target")
    parser.add_argument("--ref", help="tag, branch or commit to scan (default: latest release, else default branch)")
    parser.add_argument("--run-dir")
    args = parser.parse_args()
    print(json.dumps(acquire(args.target, args.ref, args.run_dir), indent=2))
