"""Allowlist egress proxy for repo-risk sandbox containers (stdlib only).

Runs inside its own container, attached to the default network and to an internal
(no-route) network that the resolver/scanner containers sit on. Those containers can
reach the outside world only through this proxy, which:
  * accepts only HTTP CONNECT to port 443 (TLS end to end; no plain HTTP),
  * allows only host names on the allowlist (exact, or suffix when an entry starts with "."),
  * logs every attempt, allowed or denied, as JSON lines to /out/egress.jsonl.

A denied attempt is itself evidence: resolving a project should only ever talk to
package registries, so anything else (a git host, a private registry, a paste site)
is reported.

Optional WHOIS lane (third argument "whois"): a SOCKS5 listener on port 1080 for GuardDog's
maintainer-email-domain rules, which speak WHOIS (TCP 43) rather than HTTPS. It is deliberately
narrow, and sandboxed code still gets no DNS resolver:
  * SOCKS5, no-auth, CONNECT only; the target must be a host *name* (the proxy resolves it), never an IP,
  * port 43 only, and only to names whose first label contains "whois" (registry/registrar servers),
  * at most WHOIS_MAX_UP bytes sent per connection (a WHOIS query is one domain name and CRLF),
    WHOIS_MAX_DOWN bytes received, and WHOIS_MAX_CONNS connections per proxy lifetime,
  * every attempt is logged like the HTTPS lane, with lane="whois".

Usage: python egress_proxy.py <allow,list> [port] [whois]
"""

import argparse
import asyncio
import contextlib
import ipaddress
import json
import re
import time
from pathlib import Path
from typing import Any

WHOIS_PORT = 1080
WHOIS_MAX_UP = 512
WHOIS_MAX_DOWN = 1 << 20
WHOIS_MAX_CONNS = 2000
# First label must contain "whois" (whois.nic.io, ccwhois.verisign-grs.com, grs-whois.hichina.com).
# This is a coarse filter, not a trust boundary (anyone can name a host whois.<their-domain>):
# the lane is contained by port 43 only, names only, no DNS in the sandbox, and the byte and
# connection caps below.
WHOIS_HOST = re.compile(
    r"(?=[a-z0-9-]*whois)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+"
)
LOG = "/out/egress.jsonl"
MAX_HOST_NAME = 253
HTTPS_PORT, WHOIS_TCP_PORT = 443, 43
FORBIDDEN = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
BAD_GATEWAY = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"
# SOCKS5 (RFC 1928) values
SOCKS_VERSION, NO_AUTH, CMD_CONNECT = 5, 0, 1
ATYP_IPV4, ATYP_DOMAIN, ATYP_IPV6 = 1, 3, 4
REPLY_OK, REPLY_NOT_ALLOWED, REPLY_HOST_UNREACHABLE = 0, 2, 4
REPLY_COMMAND_UNSUPPORTED, REPLY_ADDRESS_UNSUPPORTED = 7, 8


class _Settings:
    """The proxy's configuration (from the command line) and its connection budget."""

    def __init__(self) -> None:
        self.allow: list[str] = []
        self.port = 3128
        self.whois = False
        self.whois_connections = 0


SETTINGS = _Settings()


def configure(argv: list[str] | None = None) -> None:
    """Read the allowlist, port and optional WHOIS lane from argv (the command line by default)."""
    parser = argparse.ArgumentParser(description="Allowlist egress proxy for repo-risk sandbox containers.")
    parser.add_argument("allow", help="comma-separated host names; a leading dot allows subdomains")
    parser.add_argument("port", nargs="?", type=int, default=3128)
    parser.add_argument("lane", nargs="?", help='"whois" to open the WHOIS lane')
    args = parser.parse_args(argv)
    SETTINGS.allow = [host.strip().lower() for host in args.allow.split(",") if host.strip()]
    SETTINGS.port = args.port
    SETTINGS.whois = args.lane == "whois"


def whois_host_ok(host: str) -> bool:
    """Whether host is a WHOIS server *name* (never an IP literal)."""
    host = host.lower().rstrip(".")
    if len(host) > MAX_HOST_NAME or not WHOIS_HOST.fullmatch(host):
        return False
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return True
    return False


def allowed(host: str) -> bool:
    """Whether host is on the allowlist (exactly, or under an entry that starts with a dot)."""
    host = host.lower().rstrip(".")
    for entry in SETTINGS.allow:
        if entry.startswith("."):
            if host.endswith(entry) or host == entry[1:]:
                return True
        elif host == entry:
            return True
    return False


def record(**fields: Any) -> None:
    """Append one JSON line to the egress log."""
    fields["t"] = round(time.time(), 3)
    with Path(LOG).open("a", encoding="utf-8") as log_file:
        log_file.write(json.dumps(fields) + "\n")


def _close(writer: asyncio.StreamWriter) -> None:
    with contextlib.suppress(Exception):
        writer.close()


async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, counter: dict[str, int], key: str) -> None:
    """Copy reader to writer until EOF, counting bytes under counter[key]."""
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            counter[key] += len(chunk)
            writer.write(chunk)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        _close(writer)


async def _deny(writer: asyncio.StreamWriter, response: bytes) -> None:
    writer.write(response)
    await writer.drain()
    writer.close()


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """The HTTPS lane: CONNECT to port 443 of an allowlisted host, then a byte pipe."""
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 30)
    except (OSError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        writer.close()
        return
    line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = line.split()
    method = parts[0].upper() if parts else ""
    target = parts[1] if len(parts) > 1 else ""
    if method != "CONNECT":
        record(action="denied", reason="not CONNECT (plain HTTP refused)", request=line[:300])
        await _deny(writer, FORBIDDEN)
        return
    host, _, port = target.rpartition(":")
    host = host.strip("[]")
    if port != str(HTTPS_PORT) or not allowed(host):
        reason = "port" if port != str(HTTPS_PORT) else "host not on allowlist"
        record(action="denied", host=host[:255], port=port[:6], reason=reason)
        await _deny(writer, FORBIDDEN)
        return
    try:
        upstream_reader, upstream_writer = await asyncio.wait_for(asyncio.open_connection(host, HTTPS_PORT), 30)
    except Exception as error:  # noqa: BLE001 - any upstream failure (DNS, IDNA, socket) must become a 502, not kill the handler
        record(action="error", host=host, error=str(error)[:200])
        await _deny(writer, BAD_GATEWAY)
        return
    writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    await writer.drain()
    counter = {"up": 0, "down": 0}
    await asyncio.gather(pipe(reader, upstream_writer, counter, "up"), pipe(upstream_reader, writer, counter, "down"))
    record(action="allowed", host=host, bytes_up=counter["up"], bytes_down=counter["down"])


async def pipe_capped(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, counter: dict[str, Any], key: str, cap: int
) -> None:
    """Like pipe(), but closes the connection once more than `cap` bytes have passed."""
    try:
        while True:
            chunk = await reader.read(4096)
            if not chunk:
                break
            counter[key] += len(chunk)
            if counter[key] > cap:
                counter["capped"] = key
                break
            writer.write(chunk)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        _close(writer)


def _socks_reply(code: int) -> bytes:
    return bytes([SOCKS_VERSION, code, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0])


async def _refuse(writer: asyncio.StreamWriter, code: int, **fields: Any) -> None:
    record(action="denied", lane="whois", **fields)
    try:
        writer.write(_socks_reply(code))
        await writer.drain()
    finally:
        writer.close()


async def _read_socks_request(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> tuple[int, str | None, int] | None:
    """Negotiate no-auth and read the request: (command, host or None for IPs, port), or None if refused."""
    version, count = await asyncio.wait_for(reader.readexactly(2), 15)
    methods = await asyncio.wait_for(reader.readexactly(count), 15)
    if version != SOCKS_VERSION or NO_AUTH not in methods:
        writer.write(b"\x05\xff")
        await writer.drain()
        writer.close()
        record(action="denied", lane="whois", reason="not SOCKS5 no-auth")
        return None
    writer.write(b"\x05\x00")
    await writer.drain()
    _version, command, _, address_type = await asyncio.wait_for(reader.readexactly(4), 15)
    host = None
    if address_type == ATYP_DOMAIN:
        length = (await reader.readexactly(1))[0]
        host = (await reader.readexactly(length)).decode("ascii", "replace")
    elif address_type == ATYP_IPV4:
        await reader.readexactly(4)
    elif address_type == ATYP_IPV6:
        await reader.readexactly(16)
    else:
        await _refuse(writer, REPLY_ADDRESS_UNSUPPORTED, reason="bad address type")
        return None
    port = int.from_bytes(await reader.readexactly(2), "big")
    return command, host, port


def _refusal(command: int, host: str | None, port: int) -> tuple[int, dict] | None:
    """The SOCKS reply code and log fields for a request the WHOIS lane refuses, or None to allow it."""
    if command != CMD_CONNECT:
        return REPLY_COMMAND_UNSUPPORTED, {"reason": "only CONNECT is allowed"}
    if host is None:
        return REPLY_NOT_ALLOWED, {"reason": "IP-address targets refused (names only)"}
    if port != WHOIS_TCP_PORT:
        return REPLY_NOT_ALLOWED, {"host": host[:255], "port": str(port), "reason": "port"}
    if not whois_host_ok(host):
        return REPLY_NOT_ALLOWED, {"host": host[:255], "port": "43", "reason": "not a WHOIS server name"}
    if SETTINGS.whois_connections >= WHOIS_MAX_CONNS:
        return REPLY_NOT_ALLOWED, {"host": host[:255], "port": "43", "reason": "connection budget exhausted"}
    return None


async def handle_socks(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Minimal SOCKS5 (RFC 1928) for the WHOIS lane: no auth, CONNECT, domain-name targets, port 43."""
    try:
        request = await _read_socks_request(reader, writer)
    except (OSError, TimeoutError, asyncio.IncompleteReadError):
        writer.close()
        return
    if request is None:
        return
    command, host, port = request
    refusal = _refusal(command, host, port)
    if refusal:
        code, fields = refusal
        await _refuse(writer, code, **fields)
        return
    SETTINGS.whois_connections += 1
    try:
        upstream_reader, upstream_writer = await asyncio.wait_for(asyncio.open_connection(host, WHOIS_TCP_PORT), 20)
    except Exception as error:  # noqa: BLE001 - any upstream failure (DNS, IDNA, socket) must become a SOCKS refusal
        record(action="error", lane="whois", host=host, error=str(error)[:200])
        writer.write(_socks_reply(REPLY_HOST_UNREACHABLE))
        await writer.drain()
        writer.close()
        return
    writer.write(_socks_reply(REPLY_OK))
    await writer.drain()
    counter = {"up": 0, "down": 0}
    try:
        await asyncio.wait_for(
            asyncio.gather(
                pipe_capped(reader, upstream_writer, counter, "up", WHOIS_MAX_UP),
                pipe_capped(upstream_reader, writer, counter, "down", WHOIS_MAX_DOWN),
            ),
            60,
        )
    except TimeoutError:
        counter["capped"] = "timeout"
        for stream in (writer, upstream_writer):
            _close(stream)
    entry = {
        "action": "allowed",
        "lane": "whois",
        "host": host,
        "port": "43",
        "bytes_up": counter["up"],
        "bytes_down": counter["down"],
    }
    if counter.get("capped"):
        entry["capped"] = counter["capped"]
    record(**entry)


async def main() -> None:
    """Serve the HTTPS lane (and the WHOIS lane when enabled) until stopped."""
    servers = [await asyncio.start_server(handle, "0.0.0.0", SETTINGS.port)]
    if SETTINGS.whois:
        servers.append(await asyncio.start_server(handle_socks, "0.0.0.0", WHOIS_PORT))
    record(action="start", allow=SETTINGS.allow, whois_lane=SETTINGS.whois)
    await asyncio.gather(*(server.serve_forever() for server in servers))


if __name__ == "__main__":
    configure()
    asyncio.run(main())
