"""Run every deterministic collector for a run directory, in dependency order.

Each collector runs as its own isolated Python process (-I), so one failure never
stops the others; failures become "unassessable" coverage, never extra risk.

Usage: python -I collect.py <run_dir> [--skip name,name]
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Run, load_config, log, now_iso, write_json  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
LITE_STAGES = [
    ["inventory", "lockfiles", "workflows", "history"],
    ["packages", "health"],
    ["intel", "licenses", "releases", "contributors", "reputation"],
    ["scanners", "forensics_adapter"],
]
# Deep mode: resolve complete dependency trees in the sandbox before the intel/license
# collectors read them, then run the containerised scanners instead of host-installed ones.
DEEP_STAGES = [
    ["inventory", "lockfiles", "workflows", "history"],
    ["packages", "health"],
    ["resolve"],
    ["intel", "licenses", "releases", "contributors", "reputation"],
    ["deep_scan", "forensics_adapter"],
]


def choose_mode() -> dict:
    cfg = load_config()
    want = cfg.get("mode", "auto")
    if want == "lite":
        return {"mode": "lite", "requested": want}
    from sandbox import detect_engine
    eng = detect_engine(cfg)
    if eng.get("ok"):
        return {"mode": "deep", "requested": want, "engine": eng.get("engine"), "engine_version": eng.get("version")}
    if want == "deep":
        return {"mode": "required_missing", "requested": want, "error": eng.get("error")}
    return {"mode": "lite", "requested": want, "deep_unavailable": eng.get("error")}


def run_one(name: str, run: Run) -> dict:
    t0 = time.time()
    logf = os.path.join(run.data, "logs", f"{name}.log")
    os.makedirs(os.path.dirname(logf), exist_ok=True)
    try:
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, f"{name}.py"), run.root],
                           capture_output=True, timeout={"deep_scan": 14400, "resolve": 7200}.get(name, 3600), cwd=run.tmp)
        with open(logf, "wb") as f:
            f.write(r.stderr + b"\n" + r.stdout)
        status = "ok" if r.returncode == 0 else "failed"
        tail = r.stderr.decode("utf-8", "replace").strip().splitlines()[-3:]
    except subprocess.TimeoutExpired:
        status, tail = "timeout", []
    return {"collector": name, "status": status, "seconds": round(time.time() - t0, 1), "log": os.path.relpath(logf, run.root), "tail": tail}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir")
    ap.add_argument("--skip", default="")
    a = ap.parse_args()
    run = Run(a.run_dir).ensure()
    skip = {s.strip() for s in a.skip.split(",") if s.strip()}
    mode = choose_mode()
    log(f"mode: {mode}")
    if mode["mode"] == "required_missing":
        write_json(os.path.join(run.data, "collect_status.json"), {"mode": mode, "collectors": [], "failed": []})
        print(json.dumps({"run_dir": run.root, "mode": "required_missing", "error": mode.get("error")}, indent=2))
        sys.exit(4)
    results = []
    started = now_iso()
    for stage in (DEEP_STAGES if mode["mode"] == "deep" else LITE_STAGES):
        todo = [s for s in stage if s not in skip]
        with ThreadPoolExecutor(max_workers=len(todo) or 1) as ex:
            for res in ex.map(lambda n: run_one(n, run), todo):
                log(f"{res['collector']}: {res['status']} ({res['seconds']}s)")
                results.append(res)
    status = {"mode": mode, "started": started, "finished": now_iso(), "collectors": results,
              "failed": [r["collector"] for r in results if r["status"] != "ok"], "skipped": sorted(skip)}
    write_json(os.path.join(run.data, "collect_status.json"), status)
    rf = run.read("repo_forensics.json", {}) or {}
    summary = {
        "run_dir": run.root,
        "mode": mode["mode"],
        "deep_unavailable": mode.get("deep_unavailable"),
        "failed_collectors": status["failed"],
        "repo_forensics": rf.get("status"),
        "data_files": sorted(f for f in os.listdir(run.data) if f.endswith(".json")),
        "diffs": len(os.listdir(run.diffs)) if os.path.isdir(run.diffs) else 0,
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
