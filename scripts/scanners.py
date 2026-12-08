"""Run optional third-party static scanners if the user installed them.

Only modes that never execute target code are used:
  osv-scanner  scan source (never `fix`)
  guarddog     <ecosystem> scan <dir>, npm/pypi verify <lockfile>
  malcontent   analyze <dir> (source tree and each published artifact)
  betterleaks / gitleaks  dir scan;  trufflehog filesystem --no-verification
Missing tools are reported as "not installed", which makes their coverage
unassessable rather than clean. repo-risk never installs anything.

Usage: python -I scanners.py <run_dir>
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Run, load_config, log, main_guard, run_from_argv  # noqa: E402

MAX_OUT = 3 << 20


def run_tool(cmd: list[str], run: Run, name: str, timeout: int, ok_codes=(0, 1)) -> dict:
    raw_dir = os.path.join(run.data, "scanner_raw")
    os.makedirs(raw_dir, exist_ok=True)
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, cwd=run.tmp,
                           env={**os.environ, "NO_COLOR": "1"})
    except subprocess.TimeoutExpired:
        return {"command": cmd, "status": "timeout"}
    except OSError as e:
        return {"command": cmd, "status": "error", "error": str(e)}
    out = r.stdout.decode("utf-8", "replace")
    raw = os.path.join(raw_dir, f"{name}.out")
    with open(raw, "w", encoding="utf-8") as f:
        f.write(out[:MAX_OUT])
    parsed = None
    try:
        parsed = json.loads(out) if out.strip() else None
    except ValueError:
        # some tools emit JSON lines
        lines = [ln for ln in out.splitlines() if ln.strip().startswith("{")]
        try:
            parsed = [json.loads(ln) for ln in lines][:2000] if lines else None
        except ValueError:
            parsed = None
    return {"command": [os.path.basename(cmd[0])] + cmd[1:], "status": "ok" if r.returncode in ok_codes else "failed",
            "exit_code": r.returncode, "raw_output": os.path.relpath(raw, run.root).replace(os.sep, "/"),
            "parsed": parsed if parsed is not None and len(json.dumps(parsed)) < MAX_OUT else None,
            "stderr_tail": r.stderr.decode("utf-8", "replace")[-1500:]}


def version(exe: str, flag: str = "--version") -> str | None:
    try:
        r = subprocess.run([exe, flag], capture_output=True, timeout=30)
        return (r.stdout or r.stderr).decode("utf-8", "replace").strip().splitlines()[0][:120]
    except (OSError, subprocess.SubprocessError, IndexError):
        return None


@main_guard
def main() -> None:
    run = run_from_argv(__doc__)
    cfg = load_config()["scanners"]
    timeout = int(cfg.get("timeout_seconds", 900))
    deps = run.read("dependencies.json", {}) or {}
    out: dict = {"tools": {}}
    src = run.src
    has = lambda *p: os.path.exists(os.path.join(src, *p))  # noqa: E731

    # OSV-Scanner
    exe = shutil.which("osv-scanner") if cfg.get("osv_scanner") != "off" else None
    if exe:
        out["tools"]["osv-scanner"] = {"version": version(exe),
                                       "result": run_tool([exe, "scan", "source", "-r", "--format", "json", src], run, "osv-scanner", timeout)}
    else:
        out["tools"]["osv-scanner"] = {"status": "not installed"}

    # GuardDog
    exe = shutil.which("guarddog") if cfg.get("guarddog") != "off" else None
    if exe:
        res = {}
        targets = []
        if has("package.json"):
            targets.append("npm")
        if has("setup.py") or has("pyproject.toml") or has("setup.cfg"):
            targets.append("pypi")
        if has("go.mod"):
            targets.append("go")
        if has(".github", "workflows"):
            targets.append("github_action")
        for eco in targets:
            res[f"scan_{eco}"] = run_tool([exe, eco, "scan", src, "--output-format", "json"], run, f"guarddog-{eco}", timeout)
        for lf in deps.get("lockfiles") or []:
            base = os.path.basename(lf)
            eco = "npm" if base == "package-lock.json" else "pypi" if base.startswith("requirements") else None
            if eco and "/" not in lf:
                res[f"verify_{base}"] = run_tool([exe, eco, "verify", os.path.join(src, lf), "--output-format", "json"], run,
                                                 f"guarddog-verify-{base}", timeout * 2)
        for root, dirs, _ in os.walk(run.artifacts):
            if root.count(os.sep) - run.artifacts.count(os.sep) == 2:
                eco = "npm" if f"{os.sep}npm{os.sep}" in root + os.sep else "pypi" if f"{os.sep}pypi{os.sep}" in root + os.sep else None
                if eco:
                    res[f"artifact_{os.path.basename(root)}"] = run_tool([exe, eco, "scan", root, "--output-format", "json"], run,
                                                                         f"guarddog-artifact-{os.path.basename(root)}", timeout)
                dirs[:] = []
        out["tools"]["guarddog"] = {"version": version(exe), "results": res, "ecosystems": targets}
    else:
        out["tools"]["guarddog"] = {"status": "not installed"}

    # malcontent
    exe = shutil.which("mal") or shutil.which("malcontent")
    if exe and cfg.get("malcontent") != "off":
        res = {"source": run_tool([exe, "--format", "json", "analyze", src], run, "malcontent-src", timeout, ok_codes=(0, 1, 2))}
        if os.path.isdir(run.artifacts) and os.listdir(run.artifacts):
            res["artifacts"] = run_tool([exe, "--format", "json", "analyze", run.artifacts], run, "malcontent-artifacts", timeout, ok_codes=(0, 1, 2))
        out["tools"]["malcontent"] = {"version": version(exe), "results": res}
    else:
        out["tools"]["malcontent"] = {"status": "not installed"}

    # secrets
    if cfg.get("secrets") != "off":
        b = shutil.which("betterleaks") or shutil.which("gitleaks")
        t = shutil.which("trufflehog")
        if b:
            rep = os.path.join(run.data, "scanner_raw", "secrets.json")
            os.makedirs(os.path.dirname(rep), exist_ok=True)
            r = run_tool([b, "dir", src, "--report-format", "json", "--report-path", rep, "--no-banner", "--exit-code", "0", "--redact"],
                         run, "secrets", timeout)
            try:
                with open(rep, encoding="utf-8") as f:
                    findings = json.load(f)
                r["parsed"] = [{"rule": x.get("RuleID"), "file": x.get("File"), "line": x.get("StartLine")} for x in findings][:500]
            except (OSError, ValueError):
                pass
            out["tools"]["secrets"] = {"tool": os.path.basename(b), "version": version(b, "version"), "result": r}
        elif t:
            out["tools"]["secrets"] = {"tool": "trufflehog", "version": version(t),
                                       "result": run_tool([t, "filesystem", src, "--json", "--no-verification", "--no-update"], run, "secrets", timeout)}
        else:
            out["tools"]["secrets"] = {"status": "not installed"}

    out["installed"] = [k for k, v in out["tools"].items() if v.get("status") != "not installed"]
    out["missing"] = [k for k, v in out["tools"].items() if v.get("status") == "not installed"]
    run.write("scanners.json", out)
    log(f"scanners: installed={out['installed']} missing={out['missing']}")


if __name__ == "__main__":
    main()
