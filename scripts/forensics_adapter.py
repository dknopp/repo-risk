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
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import Status, load_config, log, main_guard, run_from_argv  # noqa: E402

LICENSE_NOTICE = (
    "repo-forensics is licensed PolyForm Noncommercial 1.0.0. Non-commercial use is permitted; "
    'commercial use requires a license from its author. Set forensics_engine to "native" in '
    "~/.repo-risk/config.json for commercial work unless you hold such a license."
)
SECRET_ENV = ("TOKEN", "SECRET", "KEY", "PASSWORD", "CREDENTIAL", "AUTH")
SCRIPT_NAME = "run_forensics.sh"
# repo-forensics exit codes that mean it ran: 0 no findings, 1 findings, 2 "do not install"
COMPLETED_EXIT_CODES = (0, 1, 2)
# the first two command words are the interpreter and the script: report their names, not paths
PROGRAM_WORDS = 2


def _find_scripts(base: Path, limit: int, *, sort: bool = False) -> list[str]:
    # glob.glob, unlike Path.glob, does not descend into hidden directories
    found = glob.glob(str(base / "**" / SCRIPT_NAME), recursive=True)  # noqa: PTH207
    return (sorted(found) if sort else found)[:limit]


def find_install(config: dict) -> str | None:
    """The path of an installed repo-forensics entry point, or None."""
    candidates: list = []
    configured = (config.get("repo_forensics") or {}).get("path")
    if configured:
        root = Path(configured).expanduser()
        candidates += [root, root / SCRIPT_NAME, root / "skills" / "repo-forensics" / SCRIPT_NAME]
    env = os.environ.get("REPO_FORENSICS_HOME")
    if env:
        candidates += _find_scripts(Path(env), 3)
    home = Path.home()
    for base in (home / ".claude" / "plugins", home / ".codex", home / ".agents", home / "repo-forensics"):
        if base.is_dir():
            candidates += _find_scripts(base, 5, sort=True)
    which = shutil.which(SCRIPT_NAME) or shutil.which("repo-forensics")
    if which:
        candidates.append(which)
    for candidate in candidates:
        if Path(candidate).is_file():
            return str(Path(candidate).absolute())
    return None


def find_bash() -> str | None:
    """A bash that is not the WSL launcher (Git for Windows' bash on Windows)."""
    if os.name != "nt":
        return shutil.which("bash")
    git = shutil.which("git")
    if git:
        root = Path(git).parent.parent
        for candidate in (root / "bin" / "bash.exe", root / "usr" / "bin" / "bash.exe"):
            if candidate.is_file():
                return str(candidate)
    bash = shutil.which("bash")
    if bash and "system32" not in bash.lower():  # avoid the WSL launcher
        return bash
    return None


def _parse_output(text: str) -> Any:
    start = text.find("{")
    if start < 0:
        return None
    try:
        return json.loads(text[start:])
    except ValueError:
        return None


@main_guard
def main() -> None:
    """Run an installed repo-forensics on the source tree and write data/repo_forensics.json."""
    run = run_from_argv(__doc__)
    config = load_config()
    mode = config.get("forensics_engine", "auto")
    settings = config.get("repo_forensics") or {}
    forensics = {"mode": mode, "license_notice": LICENSE_NOTICE if settings.get("show_license_notice", True) else None}
    if mode == "native":
        forensics["status"] = Status.DISABLED
        run.write("repo_forensics.json", forensics)
        return
    script = find_install(config)
    if not script:
        forensics["status"] = Status.REQUIRED_MISSING if mode == "repo-forensics" else Status.NOT_FOUND
        forensics["detail"] = (
            "repo-forensics not found (config repo_forensics.path, REPO_FORENSICS_HOME, ~/.claude/plugins, PATH)."
        )
        run.write("repo_forensics.json", forensics)
        log(f"repo-forensics: {forensics['status']}")
        return
    if script.endswith(".sh"):
        bash = find_bash()
        if not bash:
            forensics.update(
                status=Status.ERROR, detail="bash not found to run run_forensics.sh (install Git for Windows)"
            )
            run.write("repo_forensics.json", forensics)
            return
        command = [bash, script.replace("\\", "/"), Path(run.src).as_posix(), "--format", "json"]
    else:
        command = [script, str(run.src), "--format", "json"]
    if settings.get("offline", True):
        command.append("--offline")
    env = {name: value for name, value in os.environ.items() if not any(word in name.upper() for word in SECRET_ENV)}
    forensics["command"] = [Path(word).name if index < PROGRAM_WORDS else word for index, word in enumerate(command)]
    forensics["install_path"] = script
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            timeout=int(settings.get("timeout_seconds", 900)),
            env=env,
            cwd=run.tmp_dir,
            check=False,
        )
    except subprocess.TimeoutExpired:
        forensics["status"] = Status.TIMEOUT
        run.write("repo_forensics.json", forensics)
        return
    text = completed.stdout.decode("utf-8", "replace")
    raw_output = run.data_dir / "scanner_raw" / "repo-forensics.out"
    raw_output.parent.mkdir(parents=True, exist_ok=True)
    raw_output.write_text(text, encoding="utf-8")
    parsed = _parse_output(text)
    forensics.update(
        {
            "status": Status.OK if completed.returncode in COMPLETED_EXIT_CODES else Status.FAILED,
            "exit_code": completed.returncode,
            "exit_meaning": {0: "no findings", 2: "tool verdict: do not install"}.get(completed.returncode),
            "parsed": parsed,
            "raw_output": raw_output.relative_to(run.root).as_posix(),
            "text_excerpt": None if parsed else text[:20000],
            "stderr_tail": completed.stderr.decode("utf-8", "replace")[-1500:],
        }
    )
    run.write("repo_forensics.json", forensics)
    log(f"repo-forensics: {forensics['status']} (exit {completed.returncode})")


if __name__ == "__main__":
    main()
