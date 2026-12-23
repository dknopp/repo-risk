"""Plan and run the collectors: which checks run in each mode comes from the registry.

Each check's tool declares its stage and timeout (Tool.collector), and its derived mode says whether it is
a lite or a deep check.
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

from repo_risk.checks import REGISTRY, Check, script_name
from repo_risk.core import PLUGIN_ROOT, Run, Status, load_config
from repo_risk.deep.sandbox import detect_engine
from repo_risk.tools import Mode

SCRIPTS_DIR = PLUGIN_ROOT / "scripts"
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


def collector_checks() -> list[Check]:
    """The checks collect runs, in pipeline (Check) order."""
    return [check for check in Check if check in REGISTRY and REGISTRY[check].collector is not None]


def stages_for(mode: Mode) -> list[list[Check]]:
    """The checks of one mode, grouped by stage; empty stages are left out.

    Lite runs the lite checks. Deep runs the deep checks and every lite check no deep one replaces.
    """
    checks = collector_checks()
    if mode is Mode.DEEP:
        replaced = {
            name for check in checks if REGISTRY[check].mode is Mode.DEEP for name in REGISTRY[check].collector.replaces
        }
        selected = [check for check in checks if REGISTRY[check].mode is Mode.DEEP or check.value not in replaced]
    else:
        selected = [check for check in checks if REGISTRY[check].mode is Mode.LITE]
    stages = sorted({REGISTRY[check].collector.stage for check in selected})
    return [[check for check in selected if REGISTRY[check].collector.stage == stage] for stage in stages]


def stage_names(mode: Mode) -> list[list[str]]:
    """stages_for as script names, the names collect logs, records and accepts in --skip."""
    return [[script_name(check) for check in stage] for stage in stages_for(mode)]


def collector_path(name: str) -> Path:
    """A collector is a script (name.py) or a package with a __main__.py (name/)."""
    package = SCRIPTS_DIR / name
    return package if (package / "__main__.py").is_file() else SCRIPTS_DIR / f"{name}.py"


def run_one(check: Check, run: Run) -> dict:
    """Run one collector as an isolated Python process and record how it went."""
    name = script_name(check)
    started = time.time()
    log_file = run.data_dir / "logs" / f"{name}.log"
    log_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        completed = subprocess.run(
            [sys.executable, "-I", str(collector_path(name)), str(run.root)],
            capture_output=True,
            timeout=REGISTRY[check].collector.timeout,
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
