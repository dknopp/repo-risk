"""Run every deterministic collector for a run directory, in dependency order.

Each collector runs as its own isolated Python process (-I), so one failure never
stops the others; failures become "unassessable" coverage, never extra risk.

Usage: python -I collect.py <run_dir> [--skip name,name]
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from common import Run, Status, load_config, log, now_iso, write_json  # noqa: E402
from sandbox import detect_engine  # noqa: E402

LITE_STAGES = [
    ["inventory", "dependencies", "workflows", "history"],
    ["packages", "health"],
    ["intel", "licenses", "releases", "contributors", "reputation"],
    ["scanners", "forensics_adapter"],
]
# Deep mode: resolve complete dependency trees in the sandbox before the intel/license
# collectors read them, then run the containerised scanners instead of host-installed ones.
DEEP_STAGES = [
    ["inventory", "dependencies", "workflows", "history"],
    ["packages", "health"],
    ["resolve"],
    ["intel", "licenses", "releases", "contributors", "reputation"],
    ["deep_scan", "forensics_adapter"],
]
TIMEOUTS = {"deep_scan": 14400, "resolve": 7200}
DEFAULT_TIMEOUT = 3600
EXIT_REQUIRED_MISSING = 4


def choose_mode() -> dict:
    """Deep mode when a container engine works (or is required), else lite."""
    config = load_config()
    want = config.get("mode", "auto")
    if want == "lite":
        return {"mode": "lite", "requested": want}
    engine = detect_engine(config)
    if engine.get("ok"):
        return {
            "mode": "deep",
            "requested": want,
            "engine": engine.get("engine"),
            "engine_version": engine.get("version"),
        }
    if want == "deep":
        return {"mode": "required_missing", "requested": want, "error": engine.get("error")}
    return {"mode": "lite", "requested": want, "deep_unavailable": engine.get("error")}


def collector_path(name: str) -> Path:
    """A collector is a script (name.py) or a package with a __main__.py (name/)."""
    package = HERE / name
    return package if (package / "__main__.py").is_file() else HERE / f"{name}.py"


def run_one(name: str, run: Run) -> dict:
    """Run one collector as an isolated Python process and record how it went."""
    started = time.time()
    log_file = run.data_dir / "logs" / f"{name}.log"
    log_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        completed = subprocess.run(
            [sys.executable, "-I", str(collector_path(name)), str(run.root)],
            capture_output=True,
            timeout=TIMEOUTS.get(name, DEFAULT_TIMEOUT),
            cwd=run.tmp_dir,
            check=False,
        )
        log_file.write_bytes(completed.stderr + b"\n" + completed.stdout)
        status = Status.OK if completed.returncode == 0 else Status.FAILED
        tail = completed.stderr.decode("utf-8", "replace").strip().splitlines()[-3:]
    except subprocess.TimeoutExpired:
        status, tail = Status.TIMEOUT, []
    return {
        "collector": name,
        "status": status,
        "seconds": round(time.time() - started, 1),
        "log": str(log_file.relative_to(run.root)),
        "tail": tail,
    }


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
        write_json(run.data_dir / "collect_status.json", {"mode": mode, "collectors": [], "failed": []})
        print(json.dumps({"run_dir": str(run.root), "mode": "required_missing", "error": mode.get("error")}, indent=2))
        sys.exit(EXIT_REQUIRED_MISSING)
    results = []
    started = now_iso()
    for stage in DEEP_STAGES if mode["mode"] == "deep" else LITE_STAGES:
        todo = [name for name in stage if name not in skip]
        with ThreadPoolExecutor(max_workers=len(todo) or 1) as executor:
            for collector_status in executor.map(lambda name: run_one(name, run), todo):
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
    write_json(run.data_dir / "collect_status.json", status)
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


if __name__ == "__main__":
    main()
