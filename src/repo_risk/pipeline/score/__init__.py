"""Validate checkpoint findings, verify their evidence, score, and render the report.

Deterministic on purpose: an LLM proposes findings, this script decides what counts.
- Every file citation is re-checked (path inside the run dir, line range exists, quoted
  text present nearby). Unverifiable citations downgrade the finding's confidence.
- Hard gates force "High / Block": a known-malware hit from OSV/GitHub (deterministic),
  or an agent-confirmed gate (artifact code absent from the tag, install script added in a
  patch release, rewritten release tag, confirmed malicious code) backed by verified evidence.
- Missing data lowers confidence, never raises risk.
- Reputation (R6) and contributor (R8) signals are capped below "High": they raise review
  intensity but cannot by themselves condemn a project, and never clear code findings.
- License (R5) is reported as a separate commercial-use verdict, not as security risk.

The markdown report is rendered by repo_risk.pipeline.report.

Usage:
  python -I score.py <run_dir>                     # validate + score -> data/scored.json
  python -I score.py <run_dir> --render [--out DIR] # also write report.md (uses findings/summary.md)
"""

from __future__ import annotations

from repo_risk.pipeline.score.evidence import verify_evidence
from repo_risk.pipeline.score.findings import deep_mode, load_findings
from repo_risk.pipeline.score.scoring import band, score

__all__ = ["band", "deep_mode", "load_findings", "score", "verify_evidence"]
