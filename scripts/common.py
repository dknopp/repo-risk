"""Shared helpers for repo-risk collectors.

Standard library only. Nothing here ever imports, executes or evaluates content
from the target repository: repo files are opened as bytes/text data only.
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import datetime as dt
import gzip
import hashlib
import http.client
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from enum import StrEnum
from pathlib import Path
from typing import Any

USER_AGENT = "repo-risk/0.2 (open-source due-diligence scanner)"
PLUGIN_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = PLUGIN_ROOT / "config" / "default-config.json"
USER_CONFIG = Path.home() / ".repo-risk" / "config.json"

HTTP_FORBIDDEN = 403
HTTP_RETRYABLE = (429, 502, 503, 504)
MAX_RETRY_WAIT = 120
SECONDS_PER_DAY = 86400.0
# Paths longer than this need the \\?\ prefix on Windows
WINDOWS_LONG_PATH = 240
# Share of non-text bytes above which content that is not valid UTF-8 counts as binary
BINARY_SHARE = 0.30

LOGGER = logging.getLogger("repo-risk")
if not LOGGER.handlers:
    _handler = logging.StreamHandler(sys.stderr)
    _handler.setFormatter(logging.Formatter("[repo-risk] %(message)s"))
    LOGGER.addHandler(_handler)
    LOGGER.setLevel(logging.INFO)
    LOGGER.propagate = False


# --------------------------------------------------------------------------- config


def _deep_merge(base: dict, over: dict) -> dict:
    merged = copy.deepcopy(base)
    for key, value in over.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_config() -> dict:
    """The default config, overlaid with the user's config and REPO_RISK_* environment overrides."""
    config = json.loads(DEFAULT_CONFIG.read_text(encoding="utf-8"))
    if USER_CONFIG.is_file():
        try:
            config = _deep_merge(config, json.loads(USER_CONFIG.read_text(encoding="utf-8")))
        except (OSError, ValueError) as error:
            log(f"warning: ignoring unreadable {USER_CONFIG}: {error}")
    mode = os.environ.get("REPO_RISK_MODE")
    if mode in ("auto", "deep", "lite"):
        config["mode"] = mode
    engine = os.environ.get("REPO_RISK_FORENSICS_ENGINE")
    if engine in ("auto", "native", "repo-forensics"):
        config["forensics_engine"] = engine
    return {key: value for key, value in config.items() if not key.startswith("_")}


# --------------------------------------------------------------------------- run dir


class Run:
    """Paths inside one scan's run directory."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).resolve()
        self.src = self.root / "src"  # extracted source tree (data only)
        self.git = self.root / "history.git"  # bare, blobless clone
        self.artifacts = self.root / "artifacts"
        self.data_dir = self.root / "data"
        self.diffs = self.data_dir / "diffs"
        self.findings = self.root / "findings"
        self.tmp_dir = self.root / "tmp"

    @classmethod
    def create(cls, root: str | Path) -> Run:
        """The run for root, with its directories created."""
        return cls(root).ensure()

    def ensure(self) -> Run:
        """Create the run's directories; return self."""
        for path in (self.root, self.data_dir, self.diffs, self.findings, self.artifacts, self.tmp_dir):
            path.mkdir(parents=True, exist_ok=True)
        return self

    def data_path(self, name: str) -> Path:
        """Path of a file in the run's data directory."""
        return self.data_dir / name

    def read(self, name: str, default: Any = None) -> Any:
        """Parsed JSON of a data file, or default when it does not exist."""
        path = self.data_path(name)
        if not path.is_file():
            return default
        return json.loads(path.read_text(encoding="utf-8"))

    def write(self, name: str, content: Any) -> Path:
        """Write content as JSON to a data file; return its path."""
        path = self.data_path(name)
        write_json(path, content)
        return path

    @property
    def target(self) -> dict:
        """The scan target recorded by acquire.py."""
        target = self.read("target.json")
        if not target:
            raise SystemExit("target.json missing: run acquire.py first")
        return target


def write_json(path: str | Path, content: Any) -> None:
    """Write content as JSON, atomically (through a .tmp file)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".tmp")
    with partial.open("w", encoding="utf-8") as json_file:
        json.dump(content, json_file, indent=2, ensure_ascii=False, default=str)
    partial.replace(path)


def log(message: str) -> None:
    """Log a progress or warning line to stderr."""
    LOGGER.info(message)


def now_iso() -> str:
    """The current UTC time in ISO 8601, to the second."""
    return dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat()


def parse_time(text: str | None) -> dt.datetime | None:
    """Parse an ISO 8601 timestamp (UTC when it has no zone); None when it is empty or invalid."""
    if not text:
        return None
    try:
        moment = dt.datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=dt.UTC)
    return moment


def days_between(start: str | None, end: str | None) -> float | None:
    """Days from start to end, or None when either is missing."""
    start_time, end_time = parse_time(start), parse_time(end)
    if not start_time or not end_time:
        return None
    return (end_time - start_time).total_seconds() / SECONDS_PER_DAY


# --------------------------------------------------------------------------- targets

GITHUB_RE = re.compile(
    r"^(?:https?://)?(?:www\.)?github\.com[/:]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?(?:[#?].*)?$"
)


def parse_github(url: str) -> tuple[str, str]:
    """Owner and repository name from a GitHub URL or an owner/name pair."""
    url = url.strip()
    match = GITHUB_RE.match(url) or re.match(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$", url)
    if not match:
        raise ValueError(f"not a GitHub repository URL: {url!r}")
    return match.group(1), match.group(2)


# --------------------------------------------------------------------------- HTTP


class Status(StrEnum):
    """Outcome of a collector, scanner or tool run, as written to the JSON records."""

    OK = "ok"
    FAILED = "failed"
    TIMEOUT = "timeout"
    ERROR = "error"
    SKIPPED = "skipped"
    DISABLED = "disabled"
    NOT_INSTALLED = "not installed"  # an optional host scanner is not on PATH
    NOT_FOUND = "not_installed"  # repo-forensics: the skill and past reports use this spelling
    REQUIRED_MISSING = "required_missing"  # a required engine is missing: the skill stops


class HttpError(Exception):
    """An HTTP request that failed with a status code (0 when no response arrived)."""

    def __init__(self, status: int, url: str, body: str = "") -> None:
        super().__init__(f"HTTP {status} for {url}: {body[:200]}")
        self.status = status
        self.url = url
        self.body = body


_github_token_cache: list = []


def github_token() -> str | None:
    """GitHub token from the environment or the gh CLI, looked up once."""
    if _github_token_cache:
        return _github_token_cache[0]
    config = load_config()
    token = os.environ.get(config.get("keys_env", {}).get("github", "GITHUB_TOKEN")) or os.environ.get("GH_TOKEN")
    if not token and config.get("use_gh_cli_token", True) and shutil.which("gh"):
        try:
            token_lookup = subprocess.run(
                ["gh", "auth", "token"], capture_output=True, text=True, timeout=20, check=False
            )
            if token_lookup.returncode == 0:
                token = token_lookup.stdout.strip() or None
        except (OSError, subprocess.SubprocessError):
            token = None
    _github_token_cache.append(token)
    return token


def http_request(  # noqa: PLR0913 - keyword options shared by every collector's HTTP calls
    url: str,
    *,
    method: str = "GET",
    json_body: Any = None,
    headers: dict | None = None,
    timeout: int = 60,
    retries: int = 3,
    raw: bool = False,
    max_bytes: int | None = None,
) -> Any:
    """Return parsed JSON (or bytes when raw=True). Raises HttpError on 4xx/5xx after retries."""
    if not url.startswith("https://"):
        raise ValueError(f"refusing non-HTTPS URL: {url}")
    all_headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"}
    if headers:
        all_headers.update(headers)
    body = None
    if json_body is not None:
        body = json.dumps(json_body).encode()
        all_headers.setdefault("Content-Type", "application/json")
    last_error: Exception | None = None
    for attempt in range(retries):
        request = urllib.request.Request(url, data=body, headers=all_headers, method=method)
        try:
            return _fetch_once(request, timeout, max_bytes, raw=raw)
        except urllib.error.HTTPError as error:
            text = ""
            with contextlib.suppress(OSError, http.client.HTTPException):  # the error body is optional detail
                text = error.read().decode("utf-8", "replace")
            if error.code in HTTP_RETRYABLE or (error.code == HTTP_FORBIDDEN and "rate limit" in text.lower()):
                wait = _retry_after(error, attempt)
                log(f"HTTP {error.code} from {urllib.parse.urlsplit(url).netloc}; retrying in {wait}s")
                time.sleep(wait)
                last_error = HttpError(error.code, url, text)
                continue
            raise HttpError(error.code, url, text) from error
        except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
            last_error = error
            time.sleep(2 * (attempt + 1))
    if isinstance(last_error, HttpError):
        raise last_error
    raise HttpError(0, url, str(last_error))


def _fetch_once(request: urllib.request.Request, timeout: int, max_bytes: int | None, *, raw: bool) -> Any:
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = _read_limited(response, max_bytes)
        if response.headers.get("Content-Encoding") == "gzip":
            payload = gzip.decompress(payload)
        if raw:
            return payload
        if not payload:
            return None
        return json.loads(payload.decode("utf-8", "replace"))


def _retry_after(error: urllib.error.HTTPError, attempt: int) -> int:
    retry_after = error.headers.get("Retry-After") if error.headers else None
    if retry_after and retry_after.isdigit():
        return min(int(retry_after), MAX_RETRY_WAIT)
    reset = error.headers.get("X-RateLimit-Reset") if error.headers else None
    if reset and reset.isdigit():
        return max(1, min(int(reset) - int(time.time()) + 1, MAX_RETRY_WAIT))
    return 5 * (attempt + 1)


def _read_limited(response: http.client.HTTPResponse, max_bytes: int | None) -> bytes:
    if max_bytes is None:
        return response.read()
    chunks, total = [], 0
    while True:
        chunk = response.read(1 << 16)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HttpError(413, response.geturl(), f"response larger than {max_bytes} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def download(url: str, dest: str | Path, max_bytes: int, headers: dict | None = None, timeout: int = 300) -> Path:
    """Stream a download to dest with a hard size cap. HTTPS only."""
    if not url.startswith("https://"):
        raise ValueError(f"refusing non-HTTPS URL: {url}")
    dest = Path(dest)
    all_headers = {"User-Agent": USER_AGENT}
    if headers:
        all_headers.update(headers)
    request = urllib.request.Request(url, headers=all_headers)
    dest.parent.mkdir(parents=True, exist_ok=True)
    total = 0
    with urllib.request.urlopen(request, timeout=timeout) as response, dest.open("wb") as out:
        while True:
            chunk = response.read(1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                out.close()
                dest.unlink()
                raise HttpError(413, url, f"download exceeds {max_bytes // (1 << 20)} MiB cap")
            out.write(chunk)
    return dest


def gh_headers() -> dict:
    """Headers for GitHub REST calls, with the token when there is one."""
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    token = github_token()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def gh_get(path: str, params: dict | None = None, *, accept: str | None = None) -> Any:
    """Single GitHub REST call. Token is only ever sent to api.github.com."""
    url = "https://api.github.com" + path
    if params:
        url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params, doseq=True)
    headers = gh_headers()
    if accept:
        headers["Accept"] = accept
    return http_request(url, headers=headers)


def gh_paged(path: str, params: dict | None = None, *, max_items: int = 1000) -> list:
    """All pages of a GitHub list endpoint, up to max_items entries."""
    params = dict(params or {})
    params.setdefault("per_page", 100)
    out: list = []
    page = 1
    while len(out) < max_items:
        params["page"] = page
        batch = gh_get(path, params)
        if isinstance(batch, dict) and "items" in batch:
            batch = batch["items"]
        if not batch:
            break
        out.extend(batch)
        if len(batch) < params["per_page"]:
            break
        page += 1
    return out[:max_items]


def safe_call(
    func: Callable[..., Any],
    *args: Any,
    default: Any = None,
    errors: list | None = None,
    label: str = "",
    **kwargs: Any,
) -> Any:
    """Call func, record failure instead of raising. Missing data means 'unassessable', never 'risky'."""
    try:
        return func(*args, **kwargs)
    except Exception as error:  # noqa: BLE001 - collectors must never crash the run
        message = f"{label or getattr(func, '__name__', 'call')}: {type(error).__name__}: {error}"
        log("unavailable -> " + message[:300])
        if errors is not None:
            errors.append(message[:500])
        return default


# --------------------------------------------------------------------------- files

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache"}


def long_path(path: str | Path) -> str:
    """The path as a string, with the \\\\?\\ prefix Windows needs for long paths."""
    path = str(path)
    if os.name == "nt" and len(path) > WINDOWS_LONG_PATH and not path.startswith("\\\\?\\"):
        return "\\\\?\\" + path
    return path


def walk_files(root: str | Path, *, skip_dirs: Iterable[str] = SKIP_DIRS) -> Iterable[str]:
    """Yield relative POSIX paths of regular files under root."""
    root = Path(root)
    skip = set(skip_dirs)
    for dirpath, dirnames, filenames in root.walk():
        dirnames[:] = [name for name in dirnames if name not in skip]
        for filename in filenames:
            full = dirpath / filename
            if full.is_symlink():
                continue
            yield full.relative_to(root).as_posix()


def read_text(path: str | Path, limit: int = 4 << 20) -> str:
    """The first limit bytes of a file, decoded as UTF-8 (invalid bytes replaced)."""
    with Path(long_path(path)).open("rb") as source_file:
        return source_file.read(limit).decode("utf-8", "replace")


def is_binary_bytes(head: bytes) -> bool:
    """Whether the first bytes of a file look like binary rather than text."""
    if not head:
        return False
    if b"\x00" in head:
        return True
    text_chars = bytes(range(32, 127)) + b"\n\r\t\f\b\x1b"
    nontext = head.translate(None, text_chars)
    # high bytes are common in UTF-8 text; only count them when invalid UTF-8
    try:
        head.decode("utf-8")
    except UnicodeDecodeError:
        return len(nontext) / len(head) > BINARY_SHARE
    return False


def git_blob_sha1(content: bytes) -> str:
    """Object id git would give this content (used to compare artifacts to tags without fetching blobs)."""
    hasher = hashlib.sha1()
    hasher.update(b"blob %d\0" % len(content))
    hasher.update(content)
    return hasher.hexdigest()


def sha256_file(path: str | Path) -> str:
    """SHA-256 hex digest of a file."""
    hasher = hashlib.sha256()
    with Path(long_path(path)).open("rb") as source_file:
        for chunk in iter(lambda: source_file.read(1 << 20), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


# --------------------------------------------------------------------------- git (hardened)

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


# --------------------------------------------------------------------------- dependency union


def all_dependencies(run: Run, include_test: bool = False) -> list[dict]:
    """Lockfile dependencies (excluding test/example lockfiles), sandbox-resolved trees (deep mode) and the
    deps.dev graph."""
    seen: dict = {}
    for dep in (run.read("dependencies.json", {}) or {}).get("dependencies", []):
        if dep.get("in_test_dir") and not include_test:
            continue
        seen[(dep["ecosystem"], dep["name"], dep["version"])] = {**dep, "origin": "lockfile"}
    for dep in (run.read("resolve.json", {}) or {}).get("dependencies", []):  # deep mode: sandbox-resolved trees
        key = (dep["ecosystem"], dep["name"], dep["version"])
        if key not in seen and not (dep.get("in_test_dir") and not include_test):
            seen[key] = {**dep, "origin": "sandbox-resolved"}
    for dep in (run.read("packages.json", {}) or {}).get("resolved_graph_dependencies", []):
        key = (dep["ecosystem"], dep["name"], dep["version"])
        if key not in seen and dep.get("name") and dep.get("version"):
            seen[key] = {**dep, "origin": "deps.dev graph", "direct": dep.get("relation") == "DIRECT"}
    return list(seen.values())


def own_packages(run: Run) -> list[dict]:
    """The packages the project itself publishes, as found by packages.py."""
    return (run.read("packages.json", {}) or {}).get("own_packages", [])


# --------------------------------------------------------------------------- CLI helper


def run_from_argv(description: str) -> Run:
    """Parse the command line (one run directory) and return the run, its directories created."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("run_dir", help="run directory created by acquire.py")
    args = parser.parse_args()
    return Run.create(args.run_dir)


def main_guard(func: Callable[[], Any]) -> Callable[[], None]:
    """Wrap a collector main so an unexpected crash still leaves a status record."""

    def wrapper() -> None:
        try:
            func()
        except SystemExit:
            raise
        except Exception as error:  # noqa: BLE001 - any crash becomes a status record, not a traceback
            log(f"collector crashed: {type(error).__name__}: {error}")
            sys.exit(3)

    return wrapper
