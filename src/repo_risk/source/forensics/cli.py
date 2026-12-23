"""Optional adapter for alexgreensh/repo-forensics (PolyForm Noncommercial 1.0.0).

forensics_engine (config):
  auto           run repo-forensics if it is installed, otherwise skip (native engine still runs)
  repo-forensics require it; status "required_missing" if not found (orchestrator stops)
  native         never run it

repo-risk does not bundle, copy or install repo-forensics. It invokes a copy the user
installed, on the already-extracted source tree, with no repo-risk credentials in the
environment, and never with any option that executes target code. Its findings are
recorded as an additional, separately attributed source.

Usage: python -I forensics_adapter.py <run_dir>
"""

from __future__ import annotations

from repo_risk.checks import Check, run_check
from repo_risk.core import Status, log, main_guard, run_from_argv


@main_guard
def main() -> None:
    """Run an installed repo-forensics on the source tree and write data/repo_forensics.json."""
    results = run_check(Check.REPO_FORENSICS, run_from_argv(__doc__))
    if results.status in {Status.REQUIRED_MISSING, Status.NOT_FOUND}:
        log(f"repo-forensics: {results.status}")
    elif "exit_code" in results.payload:
        log(f"repo-forensics: {results.status} (exit {results.payload['exit_code']})")
