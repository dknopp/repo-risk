"""Hardened, read-only git calls against the history clone."""

from __future__ import annotations

import os
import subprocess

from repo_risk.core.run import Run

# git -c settings that keep hooks, filters, pagers, external diffs and non-HTTPS transports out of the way
_GIT_SAFE_SETTINGS = (
    "core.fsmonitor=false",
    "core.symlinks=false",
    "core.protectNTFS=true",
    "core.protectHFS=true",
    "protocol.file.allow=never",
    "protocol.ext.allow=never",
    "submodule.recurse=false",
    "transfer.fsckObjects=true",
    "credential.helper=",
    "core.pager=cat",
    "diff.external=",
    "core.sshCommand=false",
    "filter.lfs.smudge=",
    "filter.lfs.process=",
    "filter.lfs.required=false",
)


def hardened_git_env(run: Run) -> dict:
    """Environment that keeps user/system git config, hooks, LFS and credential helpers out of the way."""
    home = run.tmp_dir / "githome"
    home.mkdir(parents=True, exist_ok=True)
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(
        {
            "HOME": str(home),
            "USERPROFILE": str(home),
            "XDG_CONFIG_HOME": str(home),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_LFS_SKIP_SMUDGE": "1",
            "GIT_ASKPASS": "",
            "SSH_ASKPASS": "",
            "GIT_ALLOW_PROTOCOL": "https",
        }
    )
    return env


def hardened_git_flags(run: Run) -> list[str]:
    """`-c` options for every git call: no hooks, filters, pagers or non-HTTPS transports."""
    empty_hooks = run.tmp_dir / "no-hooks"
    empty_hooks.mkdir(parents=True, exist_ok=True)
    settings = [f"core.hooksPath={empty_hooks}", *_GIT_SAFE_SETTINGS]
    return [flag for setting in settings for flag in ("-c", setting)]


def git(run: Run, *args: str, timeout: int = 300, check: bool = True, binary: bool = False) -> str | bytes:
    """Run a read-only git command against the bare history clone."""
    command = ["git", *hardened_git_flags(run), f"--git-dir={run.git}", *args]
    completed = subprocess.run(
        command, capture_output=True, timeout=timeout, env=hardened_git_env(run), cwd=run.tmp_dir, check=False
    )
    if check and completed.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:3])} failed: {completed.stderr.decode('utf-8', 'replace')[:300]}")
    return completed.stdout if binary else completed.stdout.decode("utf-8", "replace")


def has_history(run: Run) -> bool:
    """Whether the run has a bare history clone."""
    return run.git.is_dir() and (run.git / "HEAD").is_file()
