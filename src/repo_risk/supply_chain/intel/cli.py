"""Checkpoint A data: published vulnerabilities and known-malware intelligence.

Sources (no key needed): OSV.dev (incl. MAL- malicious-package records from
ossf/malicious-packages), GitHub global advisories (reviewed + type=malware),
the repo's own published security advisories, CISA KEV, FIRST EPSS.
Optional with a key: Socket.dev package alerts.

Usage: python -I intel.py <run_dir>
"""

from __future__ import annotations

from repo_risk.checks import Check, run_check
from repo_risk.core import log, main_guard, run_from_argv


@main_guard
def main() -> None:
    """Collect vulnerability and malware intelligence and write data/intel.json."""
    run = run_from_argv(__doc__)
    report = run_check(Check.INTEL, run).payload
    log(
        f"intel: {len(report['vulnerable_dependencies'])} vulnerable deps, "
        f"{len(report['vulnerability_details'])} vuln records, {len(report['malware_hits'])} malware hits, "
        f"{len(report['kev_cves'])} KEV"
    )
