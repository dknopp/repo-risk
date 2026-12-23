"""Finding a working container engine (Podman or Docker)."""

from __future__ import annotations

import shutil
import subprocess

from repo_risk.core import load_config


class SandboxError(RuntimeError):
    """A container could not be run safely, or the engine refused a request."""


def probe_engine(name: str, exe: str) -> dict:
    """Ask one engine for its version and architecture; {ok: False, error} when it is not running."""
    version = subprocess.run(
        [exe, "version", "--format", "{{.Client.Version}}"], capture_output=True, timeout=60, check=False
    )
    engine_info = subprocess.run(
        [exe, "info", "--format", "{{.Host.Arch}}" if name == "podman" else "{{.Architecture}}"],
        capture_output=True,
        timeout=120,
        check=False,
    )
    if engine_info.returncode != 0:
        reason = engine_info.stderr.decode("utf-8", "replace").strip()[:200]
        return {"ok": False, "error": f"{name}: engine not running ({reason})"}
    return {
        "ok": True,
        "engine": name,
        "path": exe,
        "version": version.stdout.decode("utf-8", "replace").strip(),
        "arch": engine_info.stdout.decode("utf-8", "replace").strip(),
    }


def detect_engine(config: dict | None = None) -> dict:
    """Find a working Podman or Docker. Returns {ok, engine, path, version, error}."""
    config = config or load_config()
    want = (config.get("deep") or {}).get("engine", "auto")
    order = ["podman", "docker"] if want == "auto" else [want]
    errors = []
    for name in order:
        exe = shutil.which(name)
        if not exe:
            errors.append(f"{name}: not found")
            continue
        try:
            engine = probe_engine(name, exe)
        except (OSError, subprocess.SubprocessError) as error:
            errors.append(f"{name}: {error}")
            continue
        if engine["ok"]:
            return engine
        errors.append(engine["error"])
    return {"ok": False, "engine": None, "error": "; ".join(errors) or "no container engine"}
