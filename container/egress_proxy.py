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
import asyncio
import ipaddress
import json
import re
import sys
import time

ALLOW = [h.strip().lower() for h in sys.argv[1].split(",") if h.strip()]
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 3128
WHOIS = len(sys.argv) > 3 and sys.argv[3] == "whois"
WHOIS_PORT = 1080
WHOIS_MAX_UP = 512
WHOIS_MAX_DOWN = 1 << 20
WHOIS_MAX_CONNS = 2000
# First label must contain "whois" (whois.nic.io, ccwhois.verisign-grs.com, grs-whois.hichina.com).
# This is a coarse filter, not a trust boundary (anyone can name a host whois.<their-domain>):
# the lane is contained by port 43 only, names only, no DNS in the sandbox, and the byte and
# connection caps below.
WHOIS_HOST = re.compile(r"(?=[a-z0-9-]*whois)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                        r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
LOG = "/out/egress.jsonl"
_whois_conns = 0


def whois_host_ok(host: str) -> bool:
    host = host.lower().rstrip(".")
    if len(host) > 253 or not WHOIS_HOST.fullmatch(host):
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        return True


def allowed(host: str) -> bool:
    host = host.lower().rstrip(".")
    for a in ALLOW:
        if a.startswith("."):
            if host.endswith(a) or host == a[1:]:
                return True
        elif host == a:
            return True
    return False


def record(**kw) -> None:
    kw["t"] = round(time.time(), 3)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(kw) + "\n")


async def pipe(reader, writer, counter, key):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            counter[key] += len(data)
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        try:
            writer.close()
        except Exception:  # noqa: BLE001
            pass


async def handle(reader, writer):
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 30)
    except Exception:  # noqa: BLE001
        writer.close()
        return
    line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = line.split()
    method = parts[0].upper() if parts else ""
    target = parts[1] if len(parts) > 1 else ""
    if method != "CONNECT":
        record(action="denied", reason="not CONNECT (plain HTTP refused)", request=line[:300])
        writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
        await writer.drain()
        writer.close()
        return
    host, _, port = target.rpartition(":")
    host = host.strip("[]")
    if port != "443" or not allowed(host):
        record(action="denied", host=host[:255], port=port[:6], reason="port" if port != "443" else "host not on allowlist")
        writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
        await writer.drain()
        writer.close()
        return
    try:
        up_r, up_w = await asyncio.wait_for(asyncio.open_connection(host, 443), 30)
    except Exception as e:  # noqa: BLE001
        record(action="error", host=host, error=str(e)[:200])
        writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
        await writer.drain()
        writer.close()
        return
    writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    await writer.drain()
    counter = {"up": 0, "down": 0}
    await asyncio.gather(pipe(reader, up_w, counter, "up"), pipe(up_r, writer, counter, "down"))
    record(action="allowed", host=host, bytes_up=counter["up"], bytes_down=counter["down"])


async def pipe_capped(reader, writer, counter, key, cap):
    """Like pipe(), but closes the connection once more than `cap` bytes have passed."""
    try:
        while True:
            data = await reader.read(4096)
            if not data:
                break
            counter[key] += len(data)
            if counter[key] > cap:
                counter["capped"] = key
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        try:
            writer.close()
        except Exception:  # noqa: BLE001
            pass


async def handle_socks(reader, writer):
    """Minimal SOCKS5 (RFC 1928) for the WHOIS lane: no auth, CONNECT, domain-name targets, port 43."""
    global _whois_conns

    def reply(code: int) -> bytes:
        return bytes([5, code, 0, 1, 0, 0, 0, 0, 0, 0])

    async def refuse(code: int, **kw):
        record(action="denied", lane="whois", **kw)
        try:
            writer.write(reply(code))
            await writer.drain()
        finally:
            writer.close()

    try:
        ver, n = await asyncio.wait_for(reader.readexactly(2), 15)
        methods = await asyncio.wait_for(reader.readexactly(n), 15)
        if ver != 5 or 0 not in methods:
            writer.write(b"\x05\xff")
            await writer.drain()
            writer.close()
            record(action="denied", lane="whois", reason="not SOCKS5 no-auth")
            return
        writer.write(b"\x05\x00")
        await writer.drain()
        ver, cmd, _, atyp = await asyncio.wait_for(reader.readexactly(4), 15)
        if atyp == 3:
            ln = (await reader.readexactly(1))[0]
            host = (await reader.readexactly(ln)).decode("ascii", "replace")
        elif atyp == 1:
            await reader.readexactly(4)
            host = None
        elif atyp == 4:
            await reader.readexactly(16)
            host = None
        else:
            return await refuse(8, reason="bad address type")
        port = int.from_bytes(await reader.readexactly(2), "big")
    except Exception:  # noqa: BLE001
        writer.close()
        return
    if cmd != 1:
        return await refuse(7, reason="only CONNECT is allowed")
    if host is None:
        return await refuse(2, reason="IP-address targets refused (names only)")
    if port != 43:
        return await refuse(2, host=host[:255], port=str(port), reason="port")
    if not whois_host_ok(host):
        return await refuse(2, host=host[:255], port="43", reason="not a WHOIS server name")
    if _whois_conns >= WHOIS_MAX_CONNS:
        return await refuse(2, host=host[:255], port="43", reason="connection budget exhausted")
    _whois_conns += 1
    try:
        up_r, up_w = await asyncio.wait_for(asyncio.open_connection(host, 43), 20)
    except Exception as e:  # noqa: BLE001
        record(action="error", lane="whois", host=host, error=str(e)[:200])
        writer.write(reply(4))
        await writer.drain()
        writer.close()
        return
    writer.write(reply(0))
    await writer.drain()
    counter = {"up": 0, "down": 0}
    try:
        await asyncio.wait_for(asyncio.gather(pipe_capped(reader, up_w, counter, "up", WHOIS_MAX_UP),
                                              pipe_capped(up_r, writer, counter, "down", WHOIS_MAX_DOWN)), 60)
    except asyncio.TimeoutError:
        counter["capped"] = "timeout"
        for w in (writer, up_w):
            try:
                w.close()
            except Exception:  # noqa: BLE001
                pass
    rec = {"action": "allowed", "lane": "whois", "host": host, "port": "43",
           "bytes_up": counter["up"], "bytes_down": counter["down"]}
    if counter.get("capped"):
        rec["capped"] = counter["capped"]
    record(**rec)


async def main():
    server = await asyncio.start_server(handle, "0.0.0.0", PORT)
    servers = [server]
    if WHOIS:
        servers.append(await asyncio.start_server(handle_socks, "0.0.0.0", WHOIS_PORT))
    record(action="start", allow=ALLOW, whois_lane=WHOIS)
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    asyncio.run(main())
