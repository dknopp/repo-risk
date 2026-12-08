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

import glob
import json
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Run, load_config, log, main_guard, run_from_argv  # noqa: E402

LICENSE_NOTICE = ("repo-forensics is licensed PolyForm Noncommercial 1.0.0. Non-commercial use is permitted; "
                  "commercial use requires a license from its author. Set forensics_engine to \"native\" in "
                  "~/.repo-risk/config.json for commercial work unless you hold such a license.")
SECRET_ENV = ("TOKEN", "SECRET", "KEY", "PASSWORD", "CREDENTIAL", "AUTH")


def find_install(cfg: dict) -> str | None:
    cands = []
    p = (cfg.get("repo_forensics") or {}).get("path")
    if p:
        p = os.path.expanduser(p)
        cands += [p, os.path.join(p, "run_forensics.sh"), os.path.join(p, "skills", "repo-forensics", "run_forensics.sh")]
    env = os.environ.get("REPO_FORENSICS_HOME")
    if env:
        cands += glob.glob(os.path.join(env, "**", "run_forensics.sh"), recursive=True)[:3]
    home = os.path.expanduser("~")
    for base in (os.path.join(home, ".claude", "plugins"), os.path.join(home, ".codex"), os.path.join(home, ".agents"),
                 os.path.join(home, "repo-forensics")):
        if os.path.isdir(base):
            cands += sorted(glob.glob(os.path.join(base, "**", "run_forensics.sh"), recursive=True))[:5]
    which = shutil.which("run_forensics.sh") or shutil.which("repo-forensics")
    if which:
        cands.append(which)
    for c in cands:
        if os.path.isfile(c):
            return os.path.abspath(c)
    return None


def find_bash() -> str | None:
    if os.name != "nt":
        return shutil.which("bash")
    g = shutil.which("git")
    if g:
        root = os.path.dirname(os.path.dirname(g))
        for cand in (os.path.join(root, "bin", "bash.exe"), os.path.join(root, "usr", "bin", "bash.exe")):
            if os.path.isfile(cand):
                return cand
    b = shutil.which("bash")
    if b and "system32" not in b.lower():   # avoid the WSL launcher
        return b
    return None


@main_guard
def main() -> None:
    run = run_from_argv(__doc__)
    cfg = load_config()
    mode = cfg.get("forensics_engine", "auto")
    rf = cfg.get("repo_forensics") or {}
    out = {"mode": mode, "license_notice": LICENSE_NOTICE if rf.get("show_license_notice", True) else None}
    if mode == "native":
        out["status"] = "disabled"
        run.write("repo_forensics.json", out)
        return
    script = find_install(cfg)
    if not script:
        out["status"] = "required_missing" if mode == "repo-forensics" else "not_installed"
        out["detail"] = "repo-forensics not found (config repo_forensics.path, REPO_FORENSICS_HOME, ~/.claude/plugins, PATH)."
        run.write("repo_forensics.json", out)
        log(f"repo-forensics: {out['status']}")
        return
    if script.endswith(".sh"):
        bash = find_bash()
        if not bash:
            out.update(status="error", detail="bash not found to run run_forensics.sh (install Git for Windows)")
            run.write("repo_forensics.json", out)
            return
        cmd = [bash, script.replace("\\", "/"), run.src.replace("\\", "/"), "--format", "json"]
    else:
        cmd = [script, run.src, "--format", "json"]
    if rf.get("offline", True):
        cmd.append("--offline")
    env = {k: v for k, v in os.environ.items() if not any(s in k.upper() for s in SECRET_ENV)}
    out["command"] = [os.path.basename(c) if i < 2 else c for i, c in enumerate(cmd)]
    out["install_path"] = script
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=int(rf.get("timeout_seconds", 900)), env=env, cwd=run.tmp)
    except subprocess.TimeoutExpired:
        out["status"] = "timeout"
        run.write("repo_forensics.json", out)
        return
    text = r.stdout.decode("utf-8", "replace")
    raw = os.path.join(run.data, "scanner_raw", "repo-forensics.out")
    os.makedirs(os.path.dirname(raw), exist_ok=True)
    with open(raw, "w", encoding="utf-8") as f:
        f.write(text)
    parsed = None
    start = text.find("{")
    if start >= 0:
        try:
            parsed = json.loads(text[start:])
        except ValueError:
            parsed = None
    out.update({"status": "ok" if r.returncode in (0, 1, 2) else "failed", "exit_code": r.returncode,
                "exit_meaning": {0: "no findings", 2: "tool verdict: do not install"}.get(r.returncode),
                "parsed": parsed, "raw_output": os.path.relpath(raw, run.root).replace(os.sep, "/"),
                "text_excerpt": None if parsed else text[:20000], "stderr_tail": r.stderr.decode("utf-8", "replace")[-1500:]})
    run.write("repo_forensics.json", out)
    log(f"repo-forensics: {out['status']} (exit {r.returncode})")


if __name__ == "__main__":
    main()
