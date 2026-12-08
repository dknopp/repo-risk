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

import contextlib
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import PLUGIN_ROOT, Run, load_config, log  # noqa: E402

CONTAINER_DIR = os.path.join(PLUGIN_ROOT, "container")
IMAGES = os.path.join(CONTAINER_DIR, "images.json")
SANDBOX_USER = "65532:65532"
MAX_OUT = 64 << 20

# Hosts each kind of egress may reach. Nothing else is reachable from a sandbox.
ALLOW = {
    "npm": ["registry.npmjs.org"],
    "pypi": ["pypi.org", "files.pythonhosted.org"],
    "go": ["proxy.golang.org", "sum.golang.org", "vuln.go.dev"],
    "cargo": ["index.crates.io", "static.crates.io"],
    "github": ["github.com", "codeload.github.com"],
    "grype_db": ["grype.anchore.io"],
    "guarddog": ["github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com",
                 "hugovk.github.io", "packages.ecosyste.ms"],
    "sigstore": ["tuf-repo-cdn.sigstore.dev", "rekor.sigstore.dev", "fulcio.sigstore.dev"],
}


class SandboxError(RuntimeError):
    pass


def build_inputs_digest(containerfile: str) -> str:
    """Short sha256 over a Containerfile and every local file its COPY lines bring in, so a
    built image's tag changes whenever its inputs do (an old image is never silently reused)."""
    path = os.path.join(CONTAINER_DIR, containerfile)
    h = hashlib.sha256()
    files = [containerfile]
    with open(path, encoding="utf-8") as f:
        for line in f:
            parts = line.split()
            if parts and parts[0].upper() == "COPY" and not any(p.startswith("--from") for p in parts):
                files += [p for p in parts[1:-1] if not p.startswith("--")]
    for name in files:
        h.update(name.encode() + b"\0")
        with open(os.path.join(CONTAINER_DIR, name), "rb") as f:
            h.update(f.read())
    return h.hexdigest()[:12]


def _images() -> dict:
    with open(IMAGES, encoding="utf-8") as f:
        imgs = {k: v for k, v in json.load(f).items() if not k.startswith("_")}
    for spec in imgs.values():
        if spec.get("build"):
            spec["tag"] = f"{spec['tag']}-{build_inputs_digest(spec['build'])}"
    return imgs


def detect_engine(cfg: dict | None = None) -> dict:
    """Find a working Podman or Docker. Returns {ok, engine, path, version, error}."""
    cfg = cfg or load_config()
    want = (cfg.get("deep") or {}).get("engine", "auto")
    order = ["podman", "docker"] if want == "auto" else [want]
    errors = []
    for name in order:
        exe = shutil.which(name)
        if not exe:
            errors.append(f"{name}: not found")
            continue
        try:
            r = subprocess.run([exe, "version", "--format", "{{.Client.Version}}"], capture_output=True, timeout=60)
            ver = r.stdout.decode("utf-8", "replace").strip()
            r2 = subprocess.run([exe, "info", "--format", "{{.Host.Arch}}" if name == "podman" else "{{.Architecture}}"],
                                capture_output=True, timeout=120)
            if r2.returncode != 0:
                errors.append(f"{name}: engine not running ({r2.stderr.decode('utf-8', 'replace').strip()[:200]})")
                continue
            return {"ok": True, "engine": name, "path": exe, "version": ver,
                    "arch": r2.stdout.decode("utf-8", "replace").strip()}
        except (OSError, subprocess.SubprocessError) as e:
            errors.append(f"{name}: {e}")
    return {"ok": False, "engine": None, "error": "; ".join(errors) or "no container engine"}


class Sandbox:
    def __init__(self, run: Run, cfg: dict | None = None, engine: dict | None = None):
        self.run = run
        self.cfg = cfg or load_config()
        self.deep = self.cfg.get("deep") or {}
        self.eng = engine or detect_engine(self.cfg)
        if not self.eng.get("ok"):
            raise SandboxError(self.eng.get("error") or "no container engine")
        self.exe = self.eng["path"]
        self.is_podman = self.eng["engine"] == "podman"
        self.run_id = hashlib.sha256(run.root.encode()).hexdigest()[:10]
        self.raw = os.path.join(run.data, "deep_raw")
        os.makedirs(self.raw, exist_ok=True)
        self.images = _images()
        self._proxy: dict | None = None
        self.log: list = []
        # tool databases only (e.g. the Grype vulnerability DB); never project content
        self.cache_dir = os.path.expanduser(self.deep.get("cache_dir", "~/.repo-risk/cache"))
        os.makedirs(self.cache_dir, exist_ok=True)

    # ------------------------------------------------------------------ engine helpers
    def _cli(self, *args: str, timeout: int = 600, check: bool = False) -> subprocess.CompletedProcess:
        r = subprocess.run([self.exe, *args], capture_output=True, timeout=timeout,
                           env={**os.environ, "MSYS_NO_PATHCONV": "1"})
        if check and r.returncode != 0:
            raise SandboxError(f"{self.eng['engine']} {' '.join(args[:2])}: {r.stderr.decode('utf-8', 'replace').strip()[:400]}")
        return r

    def _has_image(self, ref: str) -> bool:
        return self._cli("image", "inspect", ref, timeout=60).returncode == 0

    def ensure(self, key: str) -> str:
        spec = self.images[key]
        ref = spec.get("ref") or spec["tag"]
        if self._has_image(ref):
            return ref
        if spec.get("build"):
            log(f"sandbox: building image {ref} (first use; this takes several minutes)")
            self._cli("build", "-f", os.path.join(CONTAINER_DIR, spec["build"]), "-t", ref, CONTAINER_DIR,
                      timeout=3600, check=True)
        else:
            log(f"sandbox: pulling {spec.get('label', key)} pinned at {ref.split('@')[-1][:19]}")
            self._cli("pull", "-q", ref, timeout=1800, check=True)
        return ref

    def image_report(self) -> dict:
        out = {}
        for k, spec in self.images.items():
            ref = spec.get("ref") or spec["tag"]
            out[k] = {"ref": ref, "present": self._has_image(ref)}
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
    def _check_host_path(self, path: str) -> str:
        p = os.path.realpath(path)
        allowed = [os.path.realpath(self.run.root), os.path.realpath(CONTAINER_DIR), os.path.realpath(self.cache_dir)]
        if not any(p == a or p.startswith(a + os.sep) for a in allowed):
            raise SandboxError(f"refusing to mount a path outside the run directory: {path}")
        return p

    # ------------------------------------------------------------------ run
    def run_tool(self, name: str, key: str, cmd: list[str], *, mounts: list[tuple[str, str, str]] = (),
                 network: str = "none", env: dict | None = None, timeout: int = 900, workdir: str | None = None,
                 memory: str | None = None, user: str = SANDBOX_USER, ok_codes=(0,), entrypoint: str | None = None,
                 stdin_null: bool = True, read_only: bool = True) -> dict:
        """Run one tool in a fresh hardened container. Stdout goes to data/deep_raw/<name>.out."""
        image = self.ensure(key)
        cname = f"rr-{self.run_id}-{name}-{uuid.uuid4().hex[:6]}"
        args = ["run", "--rm", "--name", cname, "--label", f"repo-risk.run={self.run_id}",
                *(["--read-only"] if read_only else []), "--cap-drop=ALL", "--security-opt=no-new-privileges",
                "--pids-limit", str(self.deep.get("pids_limit", 1024)),
                "--memory", memory or self.deep.get("memory", "4g"),
                "--cpus", str(self.deep.get("cpus", 2)),
                "--tmpfs", f"/tmp:rw,exec,nosuid,nodev,size={self.deep.get('tmpfs_size', '2g')}",
                "--user", user, "--hostname", "sandbox", "--env", "HOME=/tmp", "--env", "NO_COLOR=1"]
        if network == "none":
            args += ["--network", "none"]
        elif network == "egress":
            if not self._proxy:
                raise SandboxError("egress network requested outside an egress() block")
            purl = f"http://{self._proxy['ip']}:3128"
            args += ["--network", self._proxy["net"]]
            for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
                args += ["--env", f"{k}={purl}"]
            args += ["--env", "NO_PROXY=", "--env", "no_proxy="]
            if self._proxy.get("whois"):
                args += ["--env", f"SOCKS={self._proxy['ip']}:1080"]
        else:
            raise SandboxError(f"unknown network mode {network}")
        for host, ctr, mode in mounts:
            if mode not in ("ro", "rw"):
                raise SandboxError("mount mode must be ro or rw")
            if host.startswith("vol:"):
                vname = host[4:]
                if not (vname.startswith(f"rr-{self.run_id}-") or vname.startswith("repo-risk-")):
                    raise SandboxError(f"refusing to mount a volume repo-risk did not create: {vname}")
                args += ["-v", f"{vname}:{ctr}:{mode}"]
            else:
                args += ["-v", f"{self._check_host_path(host)}:{ctr}:{mode}"]
        for k, v in (env or {}).items():
            args += ["--env", f"{k}={v}"]
        if workdir:
            args += ["--workdir", workdir]
        if entrypoint is not None:
            args += ["--entrypoint", entrypoint]
        args += [image, *cmd]
        out_path = os.path.join(self.raw, f"{name}.out")
        t0 = time.time()
        rec = {"tool": name, "image": key, "network": network, "command": cmd}
        try:
            with open(out_path, "wb") as out:
                r = subprocess.run([self.exe, *args], stdout=out, stderr=subprocess.PIPE, timeout=timeout,
                                   stdin=subprocess.DEVNULL if stdin_null else None,
                                   env={**os.environ, "MSYS_NO_PATHCONV": "1"})
            rec.update(status="ok" if r.returncode in ok_codes else "failed", exit_code=r.returncode,
                       stderr_tail=r.stderr.decode("utf-8", "replace")[-2000:])
        except subprocess.TimeoutExpired:
            self._cli("rm", "-f", cname, timeout=120)
            rec.update(status="timeout")
        if os.path.getsize(out_path) > MAX_OUT:
            with open(out_path, "r+b") as f:
                f.truncate(MAX_OUT)
            rec["truncated"] = True
        rec["seconds"] = round(time.time() - t0, 1)
        rec["output"] = os.path.relpath(out_path, self.run.root).replace(os.sep, "/")
        self.log.append(rec)
        log(f"sandbox: {name} -> {rec['status']} ({rec['seconds']}s)")
        return rec

    # ------------------------------------------------------------------ egress
    @contextlib.contextmanager
    def egress(self, kinds: list[str], label: str, whois: bool = False):
        """Start an allowlist proxy for the given kinds of hosts; yields the log path.

        whois=True also opens the proxy's SOCKS5 WHOIS lane (TCP 43 to whois.* names only, small
        per-connection byte caps); tools inside get SOCKS=<proxy-ip>:1080. Sandboxed code still
        has no DNS resolver of its own."""
        hosts = sorted({h for k in kinds for h in ALLOW[k]})
        net = f"rr-{self.run_id}-{label}-net"
        pname = f"rr-{self.run_id}-{label}-proxy"
        logdir = os.path.join(self.run.data, "egress", label)
        os.makedirs(logdir, exist_ok=True)
        if os.path.exists(os.path.join(logdir, "egress.jsonl")):
            os.remove(os.path.join(logdir, "egress.jsonl"))
        image = self.ensure("python")
        self._cli("rm", "-f", pname, timeout=120)
        self._cli("network", "rm", "-f", net, timeout=120)
        # Podman: no DNS on the internal network at all (clients use the proxy's IP), so the
        # proxy keeps the host's resolver and sandboxed code cannot even resolve names.
        extra = ["--disable-dns"] if self.is_podman else []
        self._cli("network", "create", "--internal", *extra, "--label", f"repo-risk.run={self.run_id}", net, check=True)
        try:
            self._cli("run", "-d", "--rm", "--name", pname, "--label", f"repo-risk.run={self.run_id}",
                      "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user", SANDBOX_USER,
                      "--memory", "256m", "--pids-limit", "256",
                      "-v", f"{self._check_host_path(os.path.join(CONTAINER_DIR, 'egress_proxy.py'))}:/proxy.py:ro",
                      "-v", f"{self._check_host_path(logdir)}:/out:rw",
                      image, "python", "-I", "/proxy.py", ",".join(hosts), "3128", *(["whois"] if whois else []),
                      check=True)
            self._cli("network", "connect", net, pname, check=True)
            ip = self._cli("inspect", "-f", "{{(index .NetworkSettings.Networks \"%s\").IPAddress}}" % net, pname,
                           check=True).stdout.decode().strip()
            if not ip:
                raise SandboxError("could not find the proxy's address on the internal network")
            self._proxy = {"name": pname, "net": net, "ip": ip, "whois": whois}
            for _ in range(30):  # wait for the proxy to log its start line
                if os.path.exists(os.path.join(logdir, "egress.jsonl")):
                    break
                time.sleep(0.5)
            yield os.path.join(logdir, "egress.jsonl")
        finally:
            self._proxy = None
            self._cli("rm", "-f", pname, timeout=120)
            self._cli("network", "rm", "-f", net, timeout=120)

    def cleanup(self, volumes: bool = False) -> None:
        r = self._cli("ps", "-aq", "--filter", f"label=repo-risk.run={self.run_id}", timeout=60)
        ids = r.stdout.decode().split()
        if ids:
            self._cli("rm", "-f", *ids, timeout=300)
        if volumes:
            r = self._cli("volume", "ls", "-q", "--filter", f"label=repo-risk.run={self.run_id}", timeout=60)
            vols = r.stdout.decode().split()
            if vols:
                self._cli("volume", "rm", "-f", *vols, timeout=300)


def read_egress_log(path: str) -> dict:
    allowed, denied, errors, whois = {}, [], [], {"connections": 0, "hosts": {}, "capped": 0}
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if e.get("action") == "allowed" and e.get("lane") == "whois":
                    whois["connections"] += 1
                    whois["hosts"][e["host"]] = whois["hosts"].get(e["host"], 0) + 1
                    whois["capped"] += 1 if e.get("capped") else 0
                    continue
                if e.get("action") == "allowed":
                    a = allowed.setdefault(e["host"], {"connections": 0, "bytes_down": 0})
                    a["connections"] += 1
                    a["bytes_down"] += e.get("bytes_down", 0)
                elif e.get("action") == "denied":
                    denied.append({k: e.get(k) for k in ("lane", "host", "port", "reason", "request") if e.get(k)})
                elif e.get("action") == "error":
                    errors.append({"host": e.get("host"), "error": e.get("error")})
    out = {"allowed_hosts": allowed, "denied": denied[:200], "errors": errors[:50]}
    if whois["connections"]:
        whois["hosts"] = dict(sorted(whois["hosts"].items(), key=lambda kv: -kv[1])[:100])
        out["whois_lane"] = whois
    return out


# ---------------------------------------------------------------------- CLI

def _doctor() -> int:
    import tempfile
    cfg = load_config()
    eng = detect_engine(cfg)
    print(json.dumps({"engine": eng}, indent=2))
    if not eng["ok"]:
        return 1
    root = tempfile.mkdtemp(prefix="rr-doctor-", dir=os.path.join(PLUGIN_ROOT, "container"))
    try:
        run = Run(root).ensure()
        os.makedirs(run.src, exist_ok=True)
        with open(os.path.join(run.src, "probe.txt"), "w") as f:
            f.write("probe")
        sb = Sandbox(run, cfg, eng)
        probe = ("import os,socket,urllib.request\n"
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
                 "print(__import__('json').dumps(r))\n")
        res = {}
        rec = sb.run_tool("doctor-none", "python", ["python", "-I", "-c", probe], mounts=[(run.src, "/src", "ro")], timeout=180)
        res["network_none"] = open(os.path.join(run.root, rec["output"])).read().strip()
        with sb.egress(["pypi"], "doctor") as elog:
            rec = sb.run_tool("doctor-egress", "python", ["python", "-I", "-c", probe], mounts=[(run.src, "/src", "ro")],
                              network="egress", timeout=180)
            res["network_egress_pypi_only"] = open(os.path.join(run.root, rec["output"])).read().strip()
        res["egress_log"] = read_egress_log(elog)
        print(json.dumps(res, indent=2))
        ok_none = json.loads(res["network_none"])
        ok_eg = json.loads(res["network_egress_pypi_only"])
        good = (not ok_none["src_writable"] and not ok_none["rootfs_writable"] and ok_none["uid"] != 0
                and ok_none["pypi"] != "reachable" and ok_eg["pypi"] == "reachable" and ok_eg["example"] != "reachable"
                and ok_none["direct_ip"] != "reachable" and ok_eg["direct_ip"] != "reachable"
                and not ok_none["docker_sock"])
        print("SANDBOX OK" if good else "SANDBOX CHECK FAILED")
        return 0 if good else 2
    finally:
        shutil.rmtree(root, ignore_errors=True)


def main() -> None:
    args = sys.argv[1:]
    if not args or args[0] in ("-h", "--help"):
        print(__doc__)
        return
    if args[0] == "doctor":
        sys.exit(_doctor())
    if args[0] == "build":
        import tempfile
        root = tempfile.mkdtemp(prefix="rr-build-", dir=CONTAINER_DIR)
        try:
            sb = Sandbox(Run(root).ensure())
            for k in args[1:] or list(sb.images):
                print(k, sb.ensure(k))
        finally:
            shutil.rmtree(root, ignore_errors=True)
        return
    print(__doc__)
    sys.exit(2)


if __name__ == "__main__":
    main()
