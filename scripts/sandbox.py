"""Container sandbox for deep mode (Podman or Docker).

Every container repo-risk starts gets the same hardening, which callers cannot turn off:
  --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges --user 65532:65532
  --pids-limit, --memory, --cpus limits, a size-capped /tmp tmpfs, no host env vars,
  bind mounts only of paths inside the run directory (inputs read-only), never the
  container-engine socket, the user's home folder or credentials.
Networking is either "none" (the default) or "egress": an internal network with no
route out, whose only exit is egress_proxy.py, which allows TLS CONNECT to an allowlist
of hosts and logs every attempt. Images are pinned (container/images.json).

Usage:
  python -I sandbox.py doctor            check the engine and prove the isolation works
  python -I sandbox.py build [key ...]   pull or build the images ahead of time
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Iterable, Iterator
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import PLUGIN_ROOT, Run, Status, load_config, log  # noqa: E402

CONTAINER_DIR = PLUGIN_ROOT / "container"
IMAGES = CONTAINER_DIR / "images.json"
SANDBOX_USER = "65532:65532"
MAX_OUT = 64 << 20
ENGINE_ENV = {"MSYS_NO_PATHCONV": "1"}
PROXY_PORT = "3128"

# Hosts each kind of egress may reach. Nothing else is reachable from a sandbox.
ALLOW = {
    "npm": ["registry.npmjs.org"],
    "pypi": ["pypi.org", "files.pythonhosted.org"],
    "go": ["proxy.golang.org", "sum.golang.org", "vuln.go.dev"],
    "cargo": ["index.crates.io", "static.crates.io"],
    "github": ["github.com", "codeload.github.com"],
    "grype_db": ["grype.anchore.io"],
    "guarddog": [
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "hugovk.github.io",
        "packages.ecosyste.ms",
    ],
    "sigstore": ["tuf-repo-cdn.sigstore.dev", "rekor.sigstore.dev", "fulcio.sigstore.dev"],
}


class SandboxError(RuntimeError):
    """A container could not be run safely, or the engine refused a request."""


def build_inputs_digest(containerfile: str) -> str:
    """Short sha256 over a Containerfile and every local file its COPY lines bring in, so a
    built image's tag changes whenever its inputs do (an old image is never silently reused)."""
    container_dir = Path(CONTAINER_DIR)
    hasher = hashlib.sha256()
    files = [containerfile]
    for line in (container_dir / containerfile).read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if parts and parts[0].upper() == "COPY" and not any(part.startswith("--from") for part in parts):
            files += [part for part in parts[1:-1] if not part.startswith("--")]
    for name in files:
        hasher.update(name.encode() + b"\0")
        hasher.update((container_dir / name).read_bytes())
    return hasher.hexdigest()[:12]


def _images() -> dict:
    images = {key: spec for key, spec in json.loads(IMAGES.read_text(encoding="utf-8")).items() if key[0] != "_"}
    for spec in images.values():
        if spec.get("build"):
            spec["tag"] = f"{spec['tag']}-{build_inputs_digest(spec['build'])}"
    return images


def _probe_engine(name: str, exe: str) -> dict:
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
            engine = _probe_engine(name, exe)
        except (OSError, subprocess.SubprocessError) as error:
            errors.append(f"{name}: {error}")
            continue
        if engine["ok"]:
            return engine
        errors.append(engine["error"])
    return {"ok": False, "engine": None, "error": "; ".join(errors) or "no container engine"}


class Sandbox:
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
        self.images = _images()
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
    def _network_args(self, network: str) -> list[str]:
        if network == "none":
            return ["--network", "none"]
        if network != "egress":
            raise SandboxError(f"unknown network mode {network}")
        if not self._proxy:
            raise SandboxError("egress network requested outside an egress() block")
        proxy_url = f"http://{self._proxy['ip']}:{PROXY_PORT}"
        args = ["--network", self._proxy["net"]]
        for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
            args += ["--env", f"{name}={proxy_url}"]
        args += ["--env", "NO_PROXY=", "--env", "no_proxy="]
        if self._proxy.get("whois"):
            args += ["--env", f"SOCKS={self._proxy['ip']}:1080"]
        return args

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

    # ------------------------------------------------------------------ egress
    def _start_proxy(self, proxy: str, image: str, log_dir: Path, proxy_args: list[str]) -> None:
        self._cli(
            "run",
            "-d",
            "--rm",
            "--name",
            proxy,
            "--label",
            f"repo-risk.run={self.run_id}",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user",
            SANDBOX_USER,
            "--memory",
            "256m",
            "--pids-limit",
            "256",
            "-v",
            f"{self._check_host_path(CONTAINER_DIR / 'egress_proxy.py')}:/proxy.py:ro",
            "-v",
            f"{self._check_host_path(log_dir)}:/out:rw",
            image,
            "python",
            "-I",
            "/proxy.py",
            *proxy_args,
            check=True,
        )

    @contextlib.contextmanager
    def egress(self, kinds: list[str], label: str, whois: bool = False) -> Iterator[Path]:
        """Start an allowlist proxy for the given kinds of hosts; yields the log path.

        whois=True also opens the proxy's SOCKS5 WHOIS lane (TCP 43 to whois.* names only, small
        per-connection byte caps); tools inside get SOCKS=<proxy-ip>:1080. Sandboxed code still
        has no DNS resolver of its own."""
        hosts = sorted({host for kind in kinds for host in ALLOW[kind]})
        net = f"rr-{self.run_id}-{label}-net"
        proxy = f"rr-{self.run_id}-{label}-proxy"
        log_dir = self.run.data_dir / "egress" / label
        log_dir.mkdir(parents=True, exist_ok=True)
        egress_log = log_dir / "egress.jsonl"
        egress_log.unlink(missing_ok=True)
        image = self.ensure("python")
        self._cli("rm", "-f", proxy, timeout=120)
        self._cli("network", "rm", "-f", net, timeout=120)
        # Podman: no DNS on the internal network at all (clients use the proxy's IP), so the
        # proxy keeps the host's resolver and sandboxed code cannot even resolve names.
        extra = ["--disable-dns"] if self.is_podman else []
        self._cli("network", "create", "--internal", *extra, "--label", f"repo-risk.run={self.run_id}", net, check=True)
        try:
            self._start_proxy(proxy, image, log_dir, [",".join(hosts), PROXY_PORT, *(["whois"] if whois else [])])
            self._cli("network", "connect", net, proxy, check=True)
            address_format = f'{{{{(index .NetworkSettings.Networks "{net}").IPAddress}}}}'
            address = self._cli("inspect", "-f", address_format, proxy, check=True).stdout.decode().strip()
            if not address:
                raise SandboxError("could not find the proxy's address on the internal network")
            self._proxy = {"name": proxy, "net": net, "ip": address, "whois": whois}
            for _ in range(30):  # wait for the proxy to log its start line
                if egress_log.exists():
                    break
                time.sleep(0.5)
            yield egress_log
        finally:
            self._proxy = None
            self._cli("rm", "-f", proxy, timeout=120)
            self._cli("network", "rm", "-f", net, timeout=120)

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


def read_egress_log(path: str | Path) -> dict:
    """Summarise an egress proxy log: allowed hosts with byte counts, denied attempts, errors and WHOIS use."""
    allowed, denied, errors, whois = {}, [], [], {"connections": 0, "hosts": {}, "capped": 0}
    path = Path(path)
    lines = path.read_text(encoding="utf-8").splitlines() if path.is_file() else []
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        action = event.get("action")
        if action == "allowed" and event.get("lane") == "whois":
            whois["connections"] += 1
            whois["hosts"][event["host"]] = whois["hosts"].get(event["host"], 0) + 1
            whois["capped"] += 1 if event.get("capped") else 0
        elif action == "allowed":
            host = allowed.setdefault(event["host"], {"connections": 0, "bytes_down": 0})
            host["connections"] += 1
            host["bytes_down"] += event.get("bytes_down", 0)
        elif action == "denied":
            fields = ("lane", "host", "port", "reason", "request")
            denied.append({field: event.get(field) for field in fields if event.get(field)})
        elif action == "error":
            errors.append({"host": event.get("host"), "error": event.get("error")})
    out = {"allowed_hosts": allowed, "denied": denied[:200], "errors": errors[:50]}
    if whois["connections"]:
        whois["hosts"] = dict(sorted(whois["hosts"].items(), key=lambda item: -item[1])[:100])
        out["whois_lane"] = whois
    return out


# ---------------------------------------------------------------------- CLI

DOCTOR_PROBE = (
    "import os,socket,urllib.request\n"
    "r={}\n"
    "r['uid']=os.getuid()\n"
    "try: open('/src/x','w'); r['src_writable']=True\n"
    "except OSError: r['src_writable']=False\n"
    "try: open('/etc/x','w'); r['rootfs_writable']=True\n"
    "except OSError: r['rootfs_writable']=False\n"
    "def tryurl(u):\n"
    "  try: urllib.request.urlopen(u,timeout=8); return 'reachable'\n"
    "  except Exception as e: return type(e).__name__+': '+str(e)[:80]\n"
    "r['pypi']=tryurl('https://pypi.org/simple/')\n"
    "r['example']=tryurl('https://example.com/')\n"
    "try: socket.create_connection(('1.1.1.1',443),timeout=6); r['direct_ip']='reachable'\n"
    "except OSError as e: r['direct_ip']=str(e)[:60]\n"
    "r['docker_sock']=os.path.exists('/var/run/docker.sock') or os.path.exists('/run/podman/podman.sock')\n"
    "print(__import__('json').dumps(r))\n"
)


def _isolation_holds(none: dict, egress: dict) -> bool:
    return (
        not none["src_writable"]
        and not none["rootfs_writable"]
        and none["uid"] != 0
        and none["pypi"] != "reachable"
        and egress["pypi"] == "reachable"
        and egress["example"] != "reachable"
        and none["direct_ip"] != "reachable"
        and egress["direct_ip"] != "reachable"
        and not none["docker_sock"]
    )


def _doctor() -> int:
    config = load_config()
    engine = detect_engine(config)
    print(json.dumps({"engine": engine}, indent=2))
    if not engine["ok"]:
        return 1
    root = tempfile.mkdtemp(prefix="rr-doctor-", dir=CONTAINER_DIR)
    try:
        run = Run.create(root)
        run.src.mkdir(parents=True, exist_ok=True)
        (run.src / "probe.txt").write_text("probe", encoding="utf-8")
        sandbox = Sandbox(run, config, engine)
        probe = ["python", "-I", "-c", DOCTOR_PROBE]
        results = {}
        record = sandbox.run_tool("doctor-none", "python", probe, mounts=[(run.src, "/src", "ro")], timeout=180)
        results["network_none"] = (run.root / record["output"]).read_text(encoding="utf-8").strip()
        with sandbox.egress(["pypi"], "doctor") as egress_log:
            record = sandbox.run_tool(
                "doctor-egress", "python", probe, mounts=[(run.src, "/src", "ro")], network="egress", timeout=180
            )
            results["network_egress_pypi_only"] = (run.root / record["output"]).read_text(encoding="utf-8").strip()
        results["egress_log"] = read_egress_log(egress_log)
        print(json.dumps(results, indent=2))
        good = _isolation_holds(json.loads(results["network_none"]), json.loads(results["network_egress_pypi_only"]))
        print("SANDBOX OK" if good else "SANDBOX CHECK FAILED")
        return 0 if good else 2
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _build(keys: list[str]) -> None:
    root = tempfile.mkdtemp(prefix="rr-build-", dir=CONTAINER_DIR)
    try:
        sandbox = Sandbox(Run.create(root))
        for key in keys or list(sandbox.images):
            print(key, sandbox.ensure(key))
    finally:
        shutil.rmtree(root, ignore_errors=True)


def main() -> None:
    """Command line: doctor (prove the isolation works) or build (prepare the images)."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", nargs="?", choices=["doctor", "build"])
    parser.add_argument("keys", nargs="*", help="build: the image keys to prepare (default: all)")
    args = parser.parse_args()
    if args.command == "doctor":
        sys.exit(_doctor())
    if args.command == "build":
        _build(args.keys)
        return
    print(__doc__)


if __name__ == "__main__":
    main()
