"""A network-free fixture for the health, reputation, contributors and licenses checks.

A run directory with a small source tree, and canned API responses served by patching
urllib.request.urlopen. Standard library only, and it imports no repo code.
"""

from __future__ import annotations

import email.message
import io
import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

FULL_NAME = "example/fixture"
REPO = "fixture"
MIT_TEXT = "MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy.\n"


def _write_json(path: Path, content: Any) -> None:
    path.write_text(json.dumps(content), encoding="utf-8")


def _write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _dependency(ecosystem: str, name: str, version: str, **flags: bool) -> dict:
    return {"ecosystem": ecosystem, "name": name, "version": version, **flags}


def build_project_run(root: Path) -> None:
    """Create the run directory the four checks read, under root."""
    for name in ("data/diffs", "findings", "artifacts", "tmp", "src"):
        (root / name).mkdir(parents=True, exist_ok=True)
    data_dir, src = root / "data", root / "src"
    _write_json(
        data_dir / "target.json",
        {"full_name": FULL_NAME, "owner": "example", "repo": REPO, "default_branch": "main"},
    )
    _write_json(
        data_dir / "repo.json",
        {
            "created_at": "2020-01-01T00:00:00Z",
            "pushed_at": "2026-12-01T00:00:00Z",
            "archived": False,
            "disabled": False,
            "fork": False,
            "stargazers_count": 10,
            "forks_count": 2,
            "open_issues_count": 3,
            "subscribers_count": 1,
            "license": "MIT",
            "owner": {"login": "example", "type": "Organization"},
            "topics": ["demo"],
        },
    )
    own = {"name": "fixture", "ecosystem": "npm", "latest": {"licenses": ["GPL-3.0-only"]}}
    _write_json(data_dir / "packages.json", {"own_packages": [own], "resolved_graph_dependencies": []})
    dependencies = [
        _dependency("npm", "left-pad", "1.3.0", direct=True, dev_only=False),
        _dependency("npm", "gpl-thing", "2.0.0", dev_only=False),
        _dependency("npm", "@scope/pkg", "1.0.0"),
        _dependency("PyPI", "devtool", "0.1", dev_only=True),
        _dependency("Hex", "elixir_thing", "1.0.0"),
    ]
    _write_json(data_dir / "dependencies.json", {"dependencies": dependencies})
    _write_json(
        data_dir / "history.json",
        {
            "authors_in_window": [{"login": "alice", "commits_in_window": 12, "first_commit": "2026-10-01T00:00:00Z"}],
            "signals": [{"login": "bob"}],
            "tags": [{"tagger": "alice"}],
        },
    )
    _write_text(src / "LICENSE", MIT_TEXT)
    _write_text(src / "SECURITY.md", "Report privately.\n")
    _write_text(src / ".github" / "CODEOWNERS", "* @alice @carol\n")
    _write_text(src / "vendor" / "lib" / "COPYING", "GNU GENERAL PUBLIC LICENSE\n  Version 3\n")
    _write_text(src / "a" / "b" / "c" / "LICENSE", MIT_TEXT)


class FakeResponse:
    """The parts of an HTTP response repo-risk reads."""

    def __init__(self, url: str, content: Any) -> None:
        self.url = url
        self.headers: dict[str, str] = {}
        self._body = io.BytesIO(json.dumps(content).encode("utf-8"))

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._body.close()

    def read(self, size: int = -1) -> bytes:
        """The next size bytes of the body."""
        return self._body.read(size)

    def geturl(self) -> str:
        """The request URL."""
        return self.url


def http_error(url: str, code: int = 404) -> urllib.error.HTTPError:
    """An HTTPError with an empty body."""
    return urllib.error.HTTPError(url, code, "Not Found", email.message.Message(), io.BytesIO(b""))


def _paged(query: dict, items: list) -> list:
    return items if query.get("page") == ["1"] else []


def _repo_response(path: str, query: dict) -> Any:
    prefix = f"/repos/{FULL_NAME}/"
    if path == prefix + "community/profile":
        return {"health_percentage": 80, "files": {"code_of_conduct": {"url": "x"}, "contributing": None}}
    if path == prefix + "contributors":
        people = [
            {"login": "alice", "contributions": 50, "type": "User"},
            {"login": "dependabot[bot]", "contributions": 5, "type": "Bot"},
        ]
        return _paged(query, people)
    if path == prefix + "releases":
        releases = [{"published_at": f"2026-{month}-01T00:00:00Z"} for month in ("01", "04", "07")]
        return _paged(query, [*releases, {"published_at": "2026-08-01T00:00:00Z", "draft": True}])
    if path == prefix + "issues":
        if query.get("state") == ["closed"]:
            closed = {"created_at": "2026-01-01T00:00:00Z", "closed_at": "2026-01-11T00:00:00Z"}
            return _paged(query, [closed, dict(closed, pull_request={})])
        return _paged(query, [{"comments": 0, "created_at": "2026-01-01T00:00:00Z"}])
    return None


def _user_response(path: str) -> Any:
    events = [{"repo": {"name": name}} for name in (FULL_NAME, FULL_NAME, "alice/other")]
    alice = {
        "type": "User",
        "created_at": "2026-09-01T00:00:00Z",
        "public_repos": 1,
        "followers": 0,
        "following": 0,
        "company": None,
        "blog": "",
        "name": "Alice",
    }
    return {
        "/users/alice": alice,
        "/users/alice/orgs": [],
        "/users/alice/gpg_keys": [{"id": 1}],
        "/users/alice/ssh_signing_keys": [],
        "/users/alice/events/public": events,
        "/users/alice/repos": [{"fork": False}, {"fork": True}],
    }.get(path)


def _search_response(host: str, path: str, query: dict) -> Any:
    if host == "hn.algolia.com":
        if query.get("tags") == ["story"]:
            hit = {"objectID": "1", "title": "Fixture released", "url": "https://example.com", "points": 5}
            return {"hits": [hit | {"num_comments": 1, "created_at": "2026-01-01T00:00:00Z"}]}
        return {"hits": [{"objectID": "2", "comment_text": "nice", "story_title": "Fixture released"}]}
    if host == "api.stackexchange.com":
        question = {"title": "How to use fixture", "link": "https://stackoverflow.com/q/1", "score": 3}
        return {"items": [question | {"answer_count": 1, "creation_date": 1700000000, "tags": [REPO]}]}
    if host == "api.search.brave.com":
        result = {"title": "t", "url": "https://example.org", "description": "d", "age": "1 day"}
        return {"web": {"results": [result]}}
    if path == "/search/issues":
        issue = {
            "number": 7,
            "title": "Is this malware?",
            "state": "closed",
            "html_url": f"https://github.com/{FULL_NAME}/issues/7",
            "comments": 2,
            "created_at": "2026-02-01T00:00:00Z",
            "user": {"login": "carol"},
            "reactions": {"total_count": 1},
        }
        return {"items": [issue]}
    return None


def _scorecard() -> dict:
    checks = [
        {"name": "Maintained", "score": 10, "reason": "active"},
        {"name": "Signed-Releases", "score": -1, "reason": "no releases"},
    ]
    return {"date": "2026-12-01", "score": 6.5, "checks": checks}


def _depsdev_batch(request: urllib.request.Request) -> dict:
    licenses = {"left-pad": ["WTFPL"], "gpl-thing": ["GPL-3.0-only"], "@scope/pkg": ["MIT"], "devtool": ["MIT"]}
    wanted = json.loads(request.data)["requests"]
    return {
        "responses": [
            {"request": entry, "version": {"licenses": licenses[entry["versionKey"]["name"]]}} for entry in wanted
        ]
    }


def _route(request: urllib.request.Request) -> Any:
    url = request.full_url
    parts = urllib.parse.urlsplit(url)
    host, path, query = parts.netloc, parts.path, urllib.parse.parse_qs(parts.query)
    if host == "api.scorecard.dev" and path == f"/projects/github.com/{FULL_NAME}":
        return _scorecard()
    if host == "api.deps.dev" and path == "/v3alpha/versionbatch" and request.get_method() == "POST":
        return _depsdev_batch(request)
    if path == "/users/carol":
        raise http_error(url, 500)
    content = _search_response(host, path, query)
    if content is None and host == "api.github.com":
        content = _repo_response(path, query)
        if content is None:
            content = _user_response(path)
    if content is None:
        raise http_error(url)
    return content


def make_urlopen(*, fail_all: bool = False) -> Callable:
    """A stand-in for urllib.request.urlopen; with fail_all, every URL is a 404."""

    def fake_urlopen(request: urllib.request.Request, timeout: float | None = None) -> FakeResponse:
        if fail_all:
            raise http_error(request.full_url)
        return FakeResponse(request.full_url, _route(request))

    return fake_urlopen


def fixture_config() -> dict:
    """The shipped default config: what load_config() gives with no user config."""
    path = Path(__file__).resolve().parent.parent / "config" / "default-config.json"
    config = json.loads(path.read_text(encoding="utf-8"))
    return {key: value for key, value in config.items() if not key.startswith("_")}
