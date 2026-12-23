"""The Sandbox: runs tools in fresh hardened containers for one run, and cleans up after them."""

from __future__ import annotations

import hashlib
import os
import subprocess
import time
import uuid
from collections.abc import Iterable
from pathlib import Path

from repo_risk.core import Run, Status, load_config, log
from repo_risk.deep.sandbox.constants import ENGINE_ENV, MAX_OUT, SANDBOX_USER
from repo_risk.deep.sandbox.egress import EgressMixin
from repo_risk.deep.sandbox.engine import SandboxError, detect_engine
from repo_risk.deep.sandbox.images import CONTAINER_DIR, load_images


class Sandbox(EgressMixin):
    """Runs tools in fresh hardened containers for one run, and cleans up after them."""

    def __init__(self, run: Run, config: dict | None = None, engine: dict | None = None) -> None:
        self.run = run
        self.config = config or load_config()
        self.deep = self.config.get("deep") or {}
        self.engine = engine or detect_engine(self.config)
        if not self.engine.get("ok"):
            raise SandboxError(self.engine.get("error") or "no container engine")
        self.exe = self.engine["path"]
        self.is_podman = self.engine["engine"] == "podman"
        self.run_id = hashlib.sha256(str(run.root).encode()).hexdigest()[:10]
        self.raw = run.data_dir / "deep_raw"
        self.raw.mkdir(parents=True, exist_ok=True)
        self.images = load_images()
        self._proxy: dict | None = None
        self.log: list = []
        # tool databases only (e.g. the Grype vulnerability DB); never project content
        self.cache_dir = Path(self.deep.get("cache_dir", "~/.repo-risk/cache")).expanduser()
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ engine helpers
    def _cli(self, *args: str, timeout: int = 600, check: bool = False) -> subprocess.CompletedProcess:
        completed = subprocess.run(
            [self.exe, *args], capture_output=True, timeout=timeout, env={**os.environ, **ENGINE_ENV}, check=False
        )
        if check and completed.returncode != 0:
            reason = completed.stderr.decode("utf-8", "replace").strip()[:400]
            raise SandboxError(f"{self.engine['engine']} {' '.join(args[:2])}: {reason}")
        return completed

    def _has_image(self, ref: str) -> bool:
        return self._cli("image", "inspect", ref, timeout=60).returncode == 0

    def ensure(self, key: str) -> str:
        """Pull or build the pinned image for key if it is not present; return its reference."""
        spec = self.images[key]
        ref = spec.get("ref") or spec["tag"]
        if self._has_image(ref):
            return ref
        if spec.get("build"):
            log(f"sandbox: building image {ref} (first use; this takes several minutes)")
            containerfile = str(CONTAINER_DIR / spec["build"])
            self._cli("build", "-f", containerfile, "-t", ref, str(CONTAINER_DIR), timeout=3600, check=True)
        else:
            log(f"sandbox: pulling {spec.get('label', key)} pinned at {ref.split('@')[-1][:19]}")
            self._cli("pull", "-q", ref, timeout=1800, check=True)
        return ref

    def image_report(self) -> dict:
        """Each image's reference and whether it is present."""
        out = {}
        for key, spec in self.images.items():
            ref = spec.get("ref") or spec["tag"]
            out[key] = {"ref": ref, "present": self._has_image(ref)}
        return out

    # ------------------------------------------------------------------ volumes
    def volume(self, suffix: str, persistent: bool = False) -> str:
        """A named volume (real Linux filesystem inside the engine's VM, so chmod works).

        Run volumes are labelled with the run id and removed by cleanup(volumes=True);
        persistent ones (tool databases) are kept between runs. Mount a volume at
        /home/scanner so it inherits the image's unprivileged owner on first use."""
        name = f"repo-risk-{suffix}" if persistent else f"rr-{self.run_id}-{suffix}"
        if self._cli("volume", "inspect", name, timeout=60).returncode != 0:
            label = "repo-risk.persistent=1" if persistent else f"repo-risk.run={self.run_id}"
            self._cli("volume", "create", "--label", label, name, check=True)
        return "vol:" + name

    # ------------------------------------------------------------------ paths
    def _check_host_path(self, path: str | Path) -> str:
        resolved = Path(path).resolve()
        allowed = [self.run.root.resolve(), Path(CONTAINER_DIR).resolve(), self.cache_dir.resolve()]
        if not any(resolved == root or resolved.is_relative_to(root) for root in allowed):
            raise SandboxError(f"refusing to mount a path outside the run directory: {path}")
        return str(resolved)

    # ------------------------------------------------------------------ run
    def _mount_args(self, mounts: Iterable[tuple[str | Path, str, str]]) -> list[str]:
        args = []
        for host, container_path, mode in mounts:
            if mode not in ("ro", "rw"):
                raise SandboxError("mount mode must be ro or rw")
            host_path = str(host)
            if host_path.startswith("vol:"):
                volume = host_path[4:]
                if not (volume.startswith((f"rr-{self.run_id}-", "repo-risk-"))):
                    raise SandboxError(f"refusing to mount a volume repo-risk did not create: {volume}")
                args += ["-v", f"{volume}:{container_path}:{mode}"]
            else:
                args += ["-v", f"{self._check_host_path(host_path)}:{container_path}:{mode}"]
        return args

    def _hardening_args(self, container: str, memory: str | None, user: str, read_only: bool) -> list[str]:
        return [
            "run",
            "--rm",
            "--name",
            container,
            "--label",
            f"repo-risk.run={self.run_id}",
            *(["--read-only"] if read_only else []),
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit",
            str(self.deep.get("pids_limit", 1024)),
            "--memory",
            memory or self.deep.get("memory", "4g"),
            "--cpus",
            str(self.deep.get("cpus", 2)),
            "--tmpfs",
            f"/tmp:rw,exec,nosuid,nodev,size={self.deep.get('tmpfs_size', '2g')}",
            "--user",
            user,
            "--hostname",
            "sandbox",
            "--env",
            "HOME=/tmp",
            "--env",
            "NO_COLOR=1",
        ]

    def run_tool(  # noqa: PLR0913 - the keyword options are the container's whole, fixed surface
        self,
        name: str,
        key: str,
        cmd: list[str],
        *,
        mounts: list[tuple[str | Path, str, str]] = (),
        network: str = "none",
        env: dict | None = None,
        timeout: int = 900,
        workdir: str | None = None,
        memory: str | None = None,
        user: str = SANDBOX_USER,
        ok_codes: tuple[int, ...] = (0,),
        entrypoint: str | None = None,
        stdin_null: bool = True,
        read_only: bool = True,
    ) -> dict:
        """Run one tool in a fresh hardened container. Stdout goes to data/deep_raw/<name>.out."""
        image = self.ensure(key)
        container = f"rr-{self.run_id}-{name}-{uuid.uuid4().hex[:6]}"
        args = self._hardening_args(container, memory, user, read_only)
        args += self._network_args(network)
        args += self._mount_args(mounts)
        for env_name, value in (env or {}).items():
            args += ["--env", f"{env_name}={value}"]
        if workdir:
            args += ["--workdir", workdir]
        if entrypoint is not None:
            args += ["--entrypoint", entrypoint]
        args += [image, *cmd]
        out_path = self.raw / f"{name}.out"
        started = time.time()
        record = {"tool": name, "image": key, "network": network, "command": cmd}
        try:
            with out_path.open("wb") as out:
                completed = subprocess.run(
                    [self.exe, *args],
                    stdout=out,
                    stderr=subprocess.PIPE,
                    timeout=timeout,
                    stdin=subprocess.DEVNULL if stdin_null else None,
                    env={**os.environ, **ENGINE_ENV},
                    check=False,
                )
            record.update(
                status=Status.OK if completed.returncode in ok_codes else Status.FAILED,
                exit_code=completed.returncode,
                stderr_tail=completed.stderr.decode("utf-8", "replace")[-2000:],
            )
        except subprocess.TimeoutExpired:
            self._cli("rm", "-f", container, timeout=120)
            record.update(status=Status.TIMEOUT)
        if out_path.stat().st_size > MAX_OUT:
            with out_path.open("r+b") as out:
                out.truncate(MAX_OUT)
            record["truncated"] = True
        record["seconds"] = round(time.time() - started, 1)
        record["output"] = out_path.relative_to(self.run.root).as_posix()
        self.log.append(record)
        log(f"sandbox: {name} -> {record['status']} ({record['seconds']}s)")
        return record

    def cleanup(self, volumes: bool = False) -> None:
        """Remove this run's containers and, with volumes=True, its volumes."""
        containers = self._cli("ps", "-aq", "--filter", f"label=repo-risk.run={self.run_id}", timeout=60)
        ids = containers.stdout.decode().split()
        if ids:
            self._cli("rm", "-f", *ids, timeout=300)
        if volumes:
            volume_list = self._cli("volume", "ls", "-q", "--filter", f"label=repo-risk.run={self.run_id}", timeout=60)
            names = volume_list.stdout.decode().split()
            if names:
                self._cli("volume", "rm", "-f", *names, timeout=300)
