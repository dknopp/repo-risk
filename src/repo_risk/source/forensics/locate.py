"""Find an installed repo-forensics and a bash to run it with."""

from __future__ import annotations

import glob
import os
import shutil
from pathlib import Path

from repo_risk.source.forensics.constants import SCRIPT_NAME


def find_scripts(base: Path, limit: int, *, sort: bool = False) -> list[str]:
    """Up to limit entry-point scripts under base."""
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
        candidates += find_scripts(Path(env), 3)
    home = Path.home()
    for base in (home / ".claude" / "plugins", home / ".codex", home / ".agents", home / "repo-forensics"):
        if base.is_dir():
            candidates += find_scripts(base, 5, sort=True)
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
