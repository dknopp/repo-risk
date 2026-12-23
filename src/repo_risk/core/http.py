"""HTTPS requests, downloads and GitHub API calls."""

from __future__ import annotations

import contextlib
import gzip
import http.client
import json
import os
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from repo_risk.core.config import load_config
from repo_risk.core.constants import HTTP_FORBIDDEN, HTTP_RETRYABLE, MAX_RETRY_WAIT, USER_AGENT
from repo_risk.core.logs import log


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
