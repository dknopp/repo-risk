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

The markdown report is rendered by report.py.

Usage:
  python -I score.py <run_dir>                     # validate + score -> data/scored.json
  python -I score.py <run_dir> --render [--out DIR] # also write report.md (uses findings/summary.md)
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from repo_risk.core import Run, load_config
from repo_risk.pipeline import report
from repo_risk.pipeline.score import score


def main() -> None:
    """Score a run and print the result; with --render, also write the report."""
    parser = argparse.ArgumentParser()
    parser.add_argument("run_dir")
    parser.add_argument("--render", action="store_true")
    parser.add_argument("--out", help="directory to copy the report into (default: config output_dir)")
    args = parser.parse_args()
    run = Run.create(args.run_dir)
    scored = score(run)
    summary = {
        "overall": scored["overall"],
        "license_verdict": scored["license_verdict"]["verdict"],
        "requirements": {
            requirement: f"{value['rating']} ({value['score']})"
            for requirement, value in scored["requirements"].items()
        },
        "flagged_findings": sum(1 for item in scored["findings"] if item["status"] == "flagged"),
        "hard_gate_candidates": len(scored["hard_gate_candidates"]),
        "checkpoint_problems": scored["coverage"]["checkpoint_problems"],
    }
    if args.render:
        out_dir = args.out or Path(load_config().get("output_dir", "./repo-risk-reports")).expanduser().resolve()
        summary["report"] = str(report.render(run, scored, out_dir))
    print(json.dumps(summary, indent=2))
