"""Validate every JSON file the checkpoint agents or the scorer are about to read.

Checks the config files and every data/*.json against schemas/, and with --stage score also the checkpoint
findings. A data file that fails is replaced by an "invalid" record (the original is kept in data/invalid/), so
its areas are unassessable and the run continues. Broken config, a missing or invalid target.json or
collect_status.json, or a --stage that does not match the collected mode stops the run. A findings file that
fails is listed under invalid_checkpoints and left as it is.
When the run is not stopped it also checks third-party and generated files (raw tool output, diffs, SBOMs,
lockfiles, checkpoint output) into data/resource_validation.json and adds a `resources` summary; those results
never stop the run.

Stages: lite and deep (before the checkpoint agents), score (before score.py). Without --stage, the collected
mode. Prints a JSON report. Exit codes: 0 continue, 1 stop, 2 bad arguments.

Usage: python -I validate.py <run_dir> [--stage lite|deep|score]
"""

from __future__ import annotations

import argparse
import json
import sys

from repo_risk.core import Run, log
from repo_risk.handoff.stages import Stage, validate_run


def main() -> None:
    """Validate a run directory and print the report as JSON."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("run_dir")
    parser.add_argument("--stage", choices=[stage.value for stage in Stage])
    args = parser.parse_args()
    run = Run(args.run_dir)
    if not run.root.is_dir():
        print(json.dumps({"ok": False, "stop": True, "problems": ["run directory not found"]}, indent=2))
        sys.exit(1)
    report = validate_run(run, Stage(args.stage) if args.stage else None)
    print(json.dumps(report.to_json(), indent=2))
    resources = report.resources or {}
    counts = ", ".join(f"{resources.get(name, 0)} {name}" for name in ("flagged", "invalid", "unavailable"))
    log(f"validate: {report.stage} {report.checked} files, {len(report.quarantined)} quarantined, stop={report.stop}")
    log(f"validate: resources {resources.get('checked_files', 0)} files, {counts}")
    if report.stop:
        sys.exit(1)
