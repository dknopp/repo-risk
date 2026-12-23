"""Checkpoint D data (native engine): registry and release-artifact forensics.

For each package this repo publishes (npm, PyPI, crates.io):
- publisher identity per version and changes over time
- provenance/attestations present in earlier versions but missing later
- install scripts or new dependencies introduced in a patch release
- versions with no matching tag, gitHead/VCS commit missing or on no branch
- unpublished/yanked versions and release bursts
- the latest published artifact compared file-by-file with the git tree it claims
  to come from, using git blob ids (no blobs need to be fetched)

Artifacts are downloaded with a size cap and extracted as data only (release_artifacts.py).

Usage: python -I releases.py <run_dir>
"""

from __future__ import annotations

from repo_risk.checks import Check, run_check
from repo_risk.core import log, main_guard, run_from_argv


@main_guard
def main() -> None:
    """Analyse each of the project's own packages and write data/releases.json."""
    run = run_from_argv(__doc__)
    report = run_check(Check.RELEASES, run).payload
    log(
        f"releases: {len(report['packages'])} packages analysed, "
        f"{len(report['hard_gate_candidates'])} hard-gate candidates"
    )
