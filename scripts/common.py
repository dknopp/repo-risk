"""Shared helpers for repo-risk collectors.

Standard library only. Nothing here ever imports, executes or evaluates content
from the target repository: repo files are opened as bytes/text data only.
"""
from __future__ import annotations

import copy
import datetime as _dt
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from typing import Any, Iterable

USER_AGENT = "repo-risk/0.2 (open-source due-diligence scanner)"
PLUGIN_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_CONFIG = os.path.join(PLUGIN_ROOT, "config", "default-config.json")
USER_CONFIG = os.path.join(os.path.expanduser("~"), ".repo-risk", "config.json")


# --------------------------------------------------------------------------- config

def _deep_merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load_config() -> dict:
    with open(DEFAULT_CONFIG, encoding="utf-8") as f:
        cfg = json.load(f)
    if os.path.isfile(USER_CONFIG):
        try:
            with open(USER_CONFIG, encoding="utf-8") as f:
                cfg = _deep_merge(cfg, json.load(f))
        except (OSError, ValueError) as e:
            log(f"warning: ignoring unreadable {USER_CONFIG}: {e}")
    mode = os.environ.get("REPO_RISK_MODE")
    if mode in ("auto", "deep", "lite"):
        cfg["mode"] = mode
    eng = os.environ.get("REPO_RISK_FORENSICS_ENGINE")
    if eng in ("auto", "native", "repo-forensics"):
        cfg["forensics_engine"] = eng
    return {k: v for k, v in cfg.items() if not k.startswith("_")}


# --------------------------------------------------------------------------- run dir

class Run:
    """Paths inside one scan's run directory."""

    def __init__(self, root: str):
        self.root = os.path.abspath(root)
        self.src = os.path.join(self.root, "src")            # extracted source tree (data only)
        self.git = os.path.join(self.root, "history.git")    # bare, blobless clone
        self.artifacts = os.path.join(self.root, "artifacts")
        self.data = os.path.join(self.root, "data")
        self.diffs = os.path.join(self.data, "diffs")
        self.findings = os.path.join(self.root, "findings")
        self.tmp = os.path.join(self.root, "tmp")

    def ensure(self) -> "Run":
        for p in (self.root, self.data, self.diffs, self.findings, self.artifacts, self.tmp):
            os.makedirs(p, exist_ok=True)
        return self

    def data_path(self, name: str) -> str:
        return os.path.join(self.data, name)

    def read(self, name: str, default: Any = None) -> Any:
        p = self.data_path(name)
        if not os.path.isfile(p):
            return default
        with open(p, encoding="utf-8") as f:
            return json.load(f)

    def write(self, name: str, obj: Any) -> str:
        p = self.data_path(name)
        write_json(p, obj)
        return p

    @property
    def target(self) -> dict:
        t = self.read("target.json")
        if not t:
            raise SystemExit("target.json missing: run acquire.py first")
        return t


def write_json(path: str, obj: Any) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False, default=str)
    os.replace(tmp, path)


def log(msg: str) -> None:
    print(f"[repo-risk] {msg}", file=sys.stderr, flush=True)


def now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


def parse_time(s: str | None) -> _dt.datetime | None:
    if not s:
        return None
    try:
        s = s.strip().replace("Z", "+00:00")
        d = _dt.datetime.fromisoformat(s)
        if d.tzinfo is None:
            d = d.replace(tzinfo=_dt.timezone.utc)
        return d
    except ValueError:
        return None


def days_between(a: str | None, b: str | None) -> float | None:
    da, db = parse_time(a), parse_time(b)
    if not da or not db:
        return None
    return (db - da).total_seconds() / 86400.0


# --------------------------------------------------------------------------- targets

GITHUB_RE = re.compile(r"^(?:https?://)?(?:www\.)?github\.com[/:]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?(?:[#?].*)?$")


def parse_github(url: str) -> tuple[str, str]:
    url = url.strip()
    m = GITHUB_RE.match(url)
    if not m:
        m2 = re.match(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$", url)
        if not m2:
            raise ValueError(f"not a GitHub repository URL: {url!r}")
        return m2.group(1), m2.group(2)
    return m.group(1), m.group(2)


# --------------------------------------------------------------------------- HTTP

class HttpError(Exception):
    def __init__(self, status: int, url: str, body: str = ""):
        super().__init__(f"HTTP {status} for {url}: {body[:200]}")
        self.status = status
        self.url = url
        self.body = body


_github_token_cache: list = []


def github_token() -> str | None:
    if _github_token_cache:
        return _github_token_cache[0]
    cfg = load_config()
    tok = os.environ.get(cfg.get("keys_env", {}).get("github", "GITHUB_TOKEN")) or os.environ.get("GH_TOKEN")
    if not tok and cfg.get("use_gh_cli_token", True) and shutil.which("gh"):
        try:
            r = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=20)
            if r.returncode == 0:
                tok = r.stdout.strip() or None
        except (OSError, subprocess.SubprocessError):
            tok = None
    _github_token_cache.append(tok)
    return tok


def http_request(url: str, *, method: str = "GET", data: Any = None, headers: dict | None = None,
                 timeout: int = 60, retries: int = 3, raw: bool = False, max_bytes: int | None = None):
    """Return parsed JSON (or bytes when raw=True). Raises HttpError on 4xx/5xx after retries."""
    if not url.startswith("https://"):
        raise ValueError(f"refusing non-HTTPS URL: {url}")
    hdrs = {"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"}
    if headers:
        hdrs.update(headers)
    body = None
    if data is not None:
        body = json.dumps(data).encode()
        hdrs.setdefault("Content-Type", "application/json")
    last: Exception | None = None
    for attempt in range(retries):
        req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                buf = _read_limited(resp, max_bytes)
                if resp.headers.get("Content-Encoding") == "gzip":
                    buf = gzip.decompress(buf)
                if raw:
                    return buf
                if not buf:
                    return None
                return json.loads(buf.decode("utf-8", "replace"))
        except urllib.error.HTTPError as e:
            text = ""
            try:
                text = e.read().decode("utf-8", "replace")
            except Exception:
                pass
            if e.code in (429, 502, 503, 504) or (e.code == 403 and "rate limit" in text.lower()):
                wait = _retry_after(e, attempt)
                log(f"HTTP {e.code} from {urllib.parse.urlsplit(url).netloc}; retrying in {wait}s")
                time.sleep(wait)
                last = HttpError(e.code, url, text)
                continue
            raise HttpError(e.code, url, text)
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            last = e
            time.sleep(2 * (attempt + 1))
    if isinstance(last, HttpError):
        raise last
    raise HttpError(0, url, str(last))


def _retry_after(e: urllib.error.HTTPError, attempt: int) -> int:
    ra = e.headers.get("Retry-After") if e.headers else None
    if ra and ra.isdigit():
        return min(int(ra), 120)
    reset = e.headers.get("X-RateLimit-Reset") if e.headers else None
    if reset and reset.isdigit():
        return max(1, min(int(reset) - int(time.time()) + 1, 120))
    return 5 * (attempt + 1)


def _read_limited(resp, max_bytes: int | None) -> bytes:
    if max_bytes is None:
        return resp.read()
    chunks, total = [], 0
    while True:
        c = resp.read(1 << 16)
        if not c:
            break
        total += len(c)
        if total > max_bytes:
            raise HttpError(413, resp.geturl(), f"response larger than {max_bytes} bytes")
        chunks.append(c)
    return b"".join(chunks)


def download(url: str, dest: str, max_bytes: int, headers: dict | None = None, timeout: int = 300) -> str:
    """Stream a download to dest with a hard size cap. HTTPS only."""
    if not url.startswith("https://"):
        raise ValueError(f"refusing non-HTTPS URL: {url}")
    hdrs = {"User-Agent": USER_AGENT}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    total = 0
    with urllib.request.urlopen(req, timeout=timeout) as resp, open(dest, "wb") as out:
        while True:
            c = resp.read(1 << 20)
            if not c:
                break
            total += len(c)
            if total > max_bytes:
                out.close()
                os.remove(dest)
                raise HttpError(413, url, f"download exceeds {max_bytes // (1 << 20)} MiB cap")
            out.write(c)
    return dest


def gh_headers() -> dict:
    h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    tok = github_token()
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    return h


def gh(path: str, params: dict | None = None, *, accept: str | None = None):
    """Single GitHub REST call. Token is only ever sent to api.github.com."""
    url = "https://api.github.com" + path
    if params:
        url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params, doseq=True)
    h = gh_headers()
    if accept:
        h["Accept"] = accept
    return http_request(url, headers=h)


def gh_paged(path: str, params: dict | None = None, *, max_items: int = 1000) -> list:
    params = dict(params or {})
    params.setdefault("per_page", 100)
    out: list = []
    page = 1
    while len(out) < max_items:
        params["page"] = page
        batch = gh(path, params)
        if isinstance(batch, dict) and "items" in batch:
            batch = batch["items"]
        if not batch:
            break
        out.extend(batch)
        if len(batch) < params["per_page"]:
            break
        page += 1
    return out[:max_items]


def safe_call(fn, *a, default=None, errors: list | None = None, label: str = "", **kw):
    """Call fn, record failure instead of raising. Missing data means 'unassessable', never 'risky'."""
    try:
        return fn(*a, **kw)
    except Exception as e:  # noqa: BLE001 - collectors must never crash the run
        msg = f"{label or getattr(fn, '__name__', 'call')}: {type(e).__name__}: {e}"
        log("unavailable -> " + msg[:300])
        if errors is not None:
            errors.append(msg[:500])
        return default


# --------------------------------------------------------------------------- safe extraction

WINDOWS_RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
_BAD_CHARS = re.compile(r'[<>:"|?*\x00-\x1f]')


def _safe_rel(name: str, strip_components: int) -> str | None:
    name = name.replace("\\", "/")
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if strip_components:
        parts = parts[strip_components:]
    if not parts or any(p == ".." for p in parts) or name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return None
    if os.name == "nt":
        for p in parts:
            stem = p.split(".")[0].lower()
            if stem in WINDOWS_RESERVED or _BAD_CHARS.search(p) or p.endswith((" ", ".")):
                return None
    return "/".join(parts)


def safe_extract(archive: str, dest: str, *, strip_components: int = 0, max_total_bytes: int = 2 << 30,
                 max_files: int = 200_000) -> dict:
    """Extract tar(.gz) or zip as plain data.

    Regular files only: symlinks, hardlinks, devices and FIFOs are skipped and recorded.
    Absolute paths, '..' traversal and (on Windows) reserved names are refused.
    No permission bits are applied, so nothing extracted is marked executable.
    """
    os.makedirs(dest, exist_ok=True)
    dest_abs = os.path.abspath(dest)
    report = {"files": 0, "bytes": 0, "skipped_links": [], "skipped_unsafe": [], "skipped_special": [], "truncated": False}

    def _target(rel: str) -> str | None:
        full = os.path.abspath(os.path.join(dest_abs, rel))
        if not (full == dest_abs or full.startswith(dest_abs + os.sep)):
            return None
        if os.name == "nt" and len(full) > 32000:
            return None
        return full

    def _write(rel: str, fobj, size: int) -> bool:
        if report["files"] >= max_files or report["bytes"] + size > max_total_bytes:
            report["truncated"] = True
            return False
        full = _target(rel)
        if full is None:
            report["skipped_unsafe"].append(rel)
            return True
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(_long(full), "wb") as out:
            shutil.copyfileobj(fobj, out, 1 << 20)
        report["files"] += 1
        report["bytes"] += size
        return True

    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as z:
            for info in z.infolist():
                if info.is_dir():
                    continue
                mode = (info.external_attr >> 16) & 0o170000
                rel = _safe_rel(info.filename, strip_components)
                if rel is None:
                    report["skipped_unsafe"].append(info.filename)
                    continue
                if mode == 0o120000:
                    report["skipped_links"].append(rel)
                    continue
                with z.open(info) as fobj:
                    if not _write(rel, fobj, info.file_size):
                        break
    else:
        with tarfile.open(archive, "r:*") as t:
            for m in t:
                rel = _safe_rel(m.name, strip_components)
                if m.isdir():
                    continue
                if rel is None:
                    report["skipped_unsafe"].append(m.name)
                    continue
                if m.issym() or m.islnk():
                    report["skipped_links"].append(f"{rel} -> {m.linkname}")
                    continue
                if not m.isfile():
                    report["skipped_special"].append(rel)
                    continue
                fobj = t.extractfile(m)
                if fobj is None:
                    continue
                if not _write(rel, fobj, m.size):
                    break
    for k in ("skipped_links", "skipped_unsafe", "skipped_special"):
        report[k] = report[k][:500]
    return report


def _long(path: str) -> str:
    if os.name == "nt" and len(path) > 240 and not path.startswith("\\\\?\\"):
        return "\\\\?\\" + path
    return path


# --------------------------------------------------------------------------- files

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache"}


def walk_files(root: str, *, skip_dirs: Iterable[str] = SKIP_DIRS) -> Iterable[str]:
    """Yield relative POSIX paths of regular files under root."""
    skip = set(skip_dirs)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            if os.path.islink(full):
                continue
            yield os.path.relpath(full, root).replace(os.sep, "/")


def read_text(path: str, limit: int = 4 << 20) -> str:
    with open(_long(path), "rb") as f:
        return f.read(limit).decode("utf-8", "replace")


def is_binary_bytes(head: bytes) -> bool:
    if not head:
        return False
    if b"\x00" in head:
        return True
    text_chars = bytes(range(32, 127)) + b"\n\r\t\f\b\x1b"
    nontext = head.translate(None, text_chars)
    # high bytes are common in UTF-8 text; only count them when invalid UTF-8
    try:
        head.decode("utf-8")
        return False
    except UnicodeDecodeError:
        return len(nontext) / len(head) > 0.30


def git_blob_sha1(data: bytes) -> str:
    """Object id git would give this content (used to compare artifacts to tags without fetching blobs)."""
    h = hashlib.sha1()
    h.update(b"blob %d\0" % len(data))
    h.update(data)
    return h.hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(_long(path), "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


# --------------------------------------------------------------------------- git (hardened)

def hardened_git_env(run: Run) -> dict:
    """Environment that keeps user/system git config, hooks, LFS and credential helpers out of the way."""
    home = os.path.join(run.tmp, "githome")
    os.makedirs(home, exist_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({
        "HOME": home,
        "USERPROFILE": home,
        "XDG_CONFIG_HOME": home,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_ASKPASS": "",
        "SSH_ASKPASS": "",
        "GIT_ALLOW_PROTOCOL": "https",
    })
    return env


def hardened_git_flags(run: Run) -> list[str]:
    empty_hooks = os.path.join(run.tmp, "no-hooks")
    os.makedirs(empty_hooks, exist_ok=True)
    return [
        "-c", f"core.hooksPath={empty_hooks}",
        "-c", "core.fsmonitor=false",
        "-c", "core.symlinks=false",
        "-c", "core.protectNTFS=true",
        "-c", "core.protectHFS=true",
        "-c", "protocol.file.allow=never",
        "-c", "protocol.ext.allow=never",
        "-c", "submodule.recurse=false",
        "-c", "transfer.fsckObjects=true",
        "-c", "credential.helper=",
        "-c", "core.pager=cat",
        "-c", "diff.external=",
        "-c", "core.sshCommand=false",
        "-c", "filter.lfs.smudge=",
        "-c", "filter.lfs.process=",
        "-c", "filter.lfs.required=false",
    ]


def git(run: Run, *args: str, timeout: int = 300, check: bool = True, binary: bool = False):
    """Run a read-only git command against the bare history clone."""
    cmd = ["git", *hardened_git_flags(run), f"--git-dir={run.git}", *args]
    r = subprocess.run(cmd, capture_output=True, timeout=timeout, env=hardened_git_env(run), cwd=run.tmp)
    if check and r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:3])} failed: {r.stderr.decode('utf-8', 'replace')[:300]}")
    return r.stdout if binary else r.stdout.decode("utf-8", "replace")


def has_history(run: Run) -> bool:
    return os.path.isdir(run.git) and os.path.isfile(os.path.join(run.git, "HEAD"))


# --------------------------------------------------------------------------- dependency union

def all_dependencies(run: Run, include_test: bool = False) -> list[dict]:
    """Lockfile dependencies (excluding test/example lockfiles), sandbox-resolved trees (deep mode) and the deps.dev graph."""
    seen: dict = {}
    for d in (run.read("dependencies.json", {}) or {}).get("dependencies", []):
        if d.get("in_test_dir") and not include_test:
            continue
        seen[(d["ecosystem"], d["name"], d["version"])] = {**d, "origin": "lockfile"}
    for d in (run.read("resolve.json", {}) or {}).get("dependencies", []):  # deep mode: sandbox-resolved trees
        k = (d["ecosystem"], d["name"], d["version"])
        if k not in seen and not (d.get("in_test_dir") and not include_test):
            seen[k] = {**d, "origin": "sandbox-resolved"}
    for d in (run.read("packages.json", {}) or {}).get("resolved_graph_dependencies", []):
        k = (d["ecosystem"], d["name"], d["version"])
        if k not in seen and d.get("name") and d.get("version"):
            seen[k] = {**d, "origin": "deps.dev graph", "direct": d.get("relation") == "DIRECT"}
    return list(seen.values())


def own_packages(run: Run) -> list[dict]:
    return (run.read("packages.json", {}) or {}).get("own_packages", [])


# --------------------------------------------------------------------------- CLI helper

def run_from_argv(description: str) -> Run:
    import argparse
    ap = argparse.ArgumentParser(description=description)
    ap.add_argument("run_dir", help="run directory created by acquire.py")
    a = ap.parse_args()
    return Run(a.run_dir).ensure()


def main_guard(fn):
    """Wrap a collector main so an unexpected crash still leaves a status record."""
    def wrapper():
        try:
            fn()
        except SystemExit:
            raise
        except Exception as e:  # noqa: BLE001
            log(f"collector crashed: {type(e).__name__}: {e}")
            sys.exit(3)
    return wrapper
