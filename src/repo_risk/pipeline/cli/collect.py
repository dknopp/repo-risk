"""Run every deterministic collector for a run directory, in dependency order.

Each collector runs as its own isolated Python process (-I), so one failure never
stops the others; failures become "unassessable" coverage, never extra risk.

Usage: python -I collect.py <run_dir> [--skip name,name]
"""

from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from repo_risk.checks import script_name
from repo_risk.core import Run, Status, log, now_iso
from repo_risk.pipeline.collect import EXIT_REQUIRED_MISSING, choose_mode, run_one, stages_for
from repo_risk.tools import Mode


def main() -> None:
    """Run the collectors stage by stage and print a summary as JSON."""
    parser = argparse.ArgumentParser()
    parser.add_argument("run_dir")
    parser.add_argument("--skip", default="")
    args = parser.parse_args()
    run = Run.create(args.run_dir)
    skip = {name.strip() for name in args.skip.split(",") if name.strip()}
    mode = choose_mode()
    log(f"mode: {mode}")
    if mode["mode"] == "required_missing":
        run.write("collect_status.json", {"mode": mode, "collectors": [], "failed": []})
        print(json.dumps({"run_dir": str(run.root), "mode": "required_missing", "error": mode.get("error")}, indent=2))
        sys.exit(EXIT_REQUIRED_MISSING)
    results = []
    started = now_iso()
    for stage in stages_for(Mode(mode["mode"])):
        todo = [check for check in stage if script_name(check) not in skip]
        with ThreadPoolExecutor(max_workers=len(todo) or 1) as executor:
            for collector_status in executor.map(lambda check: run_one(check, run), todo):
                log(f"{collector_status['collector']}: {collector_status['status']} ({collector_status['seconds']}s)")
                results.append(collector_status)
    status = {
        "mode": mode,
        "started": started,
        "finished": now_iso(),
        "collectors": results,
        "failed": [
            collector_status["collector"] for collector_status in results if collector_status["status"] != Status.OK
        ],
        "skipped": sorted(skip),
    }
    run.write("collect_status.json", status)
    forensics = run.read("repo_forensics.json", {}) or {}
    diffs = Path(run.diffs)
    summary = {
        "run_dir": str(run.root),
        "mode": mode["mode"],
        "deep_unavailable": mode.get("deep_unavailable"),
        "failed_collectors": status["failed"],
        "repo_forensics": forensics.get("status"),
        "data_files": sorted(path.name for path in run.data_dir.iterdir() if path.name.endswith(".json")),
        "diffs": len(list(diffs.iterdir())) if diffs.is_dir() else 0,
    }
    print(json.dumps(summary, indent=2))
