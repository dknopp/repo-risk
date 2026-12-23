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
import json
import shutil
import sys
import tempfile

from repo_risk.core import Run, load_config
from repo_risk.deep.sandbox.egress import read_egress_log
from repo_risk.deep.sandbox.engine import detect_engine
from repo_risk.deep.sandbox.images import CONTAINER_DIR
from repo_risk.deep.sandbox.runner import Sandbox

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
