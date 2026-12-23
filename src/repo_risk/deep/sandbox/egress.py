"""The egress allowlist proxy of the sandbox, and the summary of its log."""

from __future__ import annotations

import contextlib
import json
import time
from collections.abc import Iterator
from pathlib import Path

from repo_risk.core import Run
from repo_risk.deep.sandbox.constants import ALLOW, PROXY_PORT, SANDBOX_USER
from repo_risk.deep.sandbox.engine import SandboxError
from repo_risk.deep.sandbox.images import CONTAINER_DIR


class EgressMixin:
    """The Sandbox's egress network: an internal network whose only exit is the allowlist proxy."""

    run: Run
    run_id: str
    is_podman: bool
    _proxy: dict | None
    # Sandbox supplies _cli, _check_host_path and ensure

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
