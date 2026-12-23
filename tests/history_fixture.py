"""A network-free history fixture: a small bare clone with fixed dates, and canned GitHub and Software Heritage
responses served by patching urllib.request.urlopen. Standard library only."""

from __future__ import annotations

import email.message
import io
import json
import os
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path

FULL_NAME = "example/fixture"
BRANCH = "main"
SNAPSHOT_ID = "a" * 40
ALICE = ("Alice", "alice@example.com")
BOB = ("Bob", "bob@example.com")
CAROL = ("Carol", "carol@example.com")


def git_env(
    author: tuple[str, str], author_date: str, commit_date: str | None = None, committer: tuple[str, str] | None = None
) -> dict[str, str]:
    """An environment that ignores the user's and system git config, with a fixed identity and dates."""
    env = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
    committer = committer or author
    env.update(
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_AUTHOR_NAME=author[0],
        GIT_AUTHOR_EMAIL=author[1],
        GIT_AUTHOR_DATE=author_date,
        GIT_COMMITTER_NAME=committer[0],
        GIT_COMMITTER_EMAIL=committer[1],
        GIT_COMMITTER_DATE=commit_date or author_date,
    )
    return env


def _git(cwd: Path, env: dict[str, str], *args: str) -> str:
    command = ["git", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args]
    completed = subprocess.run(command, cwd=cwd, env=env, check=True, capture_output=True)
    return completed.stdout.decode("utf-8").strip()


def _commit(work: Path, env: dict[str, str], message: str, files: dict[str, bytes]) -> str:
    for name, content in files.items():
        path = work / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    _git(work, env, "add", "-A")
    _git(work, env, "commit", "-q", "-m", message)
    return _git(work, env, "rev-parse", "HEAD")


def build_history_run(root: Path, *, clone: bool = True) -> dict[str, str]:
    """Create a run directory with data/target.json and history.git (unless clone is False).

    Returns the commit shas by role.
    """
    work = root / "work"
    work.mkdir(parents=True)
    early = git_env(ALICE, "2020-01-01T00:00:00+00:00")
    _git(work, early, "init", "-q", "-b", BRANCH)
    shas = {"first": _commit(work, early, "Initial commit", {"README.md": b"fixture\n"})}
    second = git_env(ALICE, "2020-02-01T00:00:00+00:00")
    files = {".github/workflows/ci.yml": b"on: push\n", "package.json": b"{}\n"}
    shas["second"] = _commit(work, second, "Add CI", files)
    third = git_env(BOB, "2020-03-01T00:00:00+00:00", committer=CAROL)
    files = {"tests/fixtures/blob.bin": b"\x00\x01binary", "build.sh": b"echo build\n"}
    shas["third"] = _commit(work, third, "Update fixtures", files)
    fourth = git_env(ALICE, "2019-12-01T00:00:00+00:00", "2020-04-01T00:00:00+00:00")
    shas["fourth"] = _commit(work, fourth, "Small change", {"src/app.js": b"let app;\n"})
    _git(work, git_env(ALICE, "2020-02-02T00:00:00+00:00"), "tag", "-a", "v1.0", "-m", "v1.0", shas["second"])
    _git(work, early, "tag", "v1.1", shas["third"])
    orphan = git_env(ALICE, "2020-05-01T00:00:00+00:00")
    _git(work, orphan, "checkout", "-q", "-b", "scratch")
    shas["orphan"] = _commit(work, orphan, "Orphan commit", {"orphan.txt": b"orphan\n"})
    _git(work, orphan, "tag", "orphan")
    _git(work, orphan, "checkout", "-q", BRANCH)
    _git(work, orphan, "branch", "-q", "-D", "scratch")
    if clone:
        _git(root, early, "clone", "-q", "--bare", str(work), str(root / "history.git"))
    for name in ("data/diffs", "tmp"):
        (root / name).mkdir(parents=True, exist_ok=True)
    target = {"full_name": FULL_NAME, "default_branch": BRANCH, "default_branch_sha": shas["fourth"]}
    (root / "data" / "target.json").write_text(json.dumps(target), encoding="utf-8")
    return shas


class FakeResponse:
    """The parts of an HTTP response that repo_risk.core.http reads."""

    def __init__(self, url: str, content: object) -> None:
        self.url = url
        self.body = io.BytesIO(json.dumps(content).encode())
        self.headers: dict[str, str] = {}

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.body.close()

    def read(self, size: int = -1) -> bytes:
        """The next bytes of the body."""
        return self.body.read(size)

    def geturl(self) -> str:
        """The requested URL."""
        return self.url


def not_found(url: str) -> urllib.error.HTTPError:
    """A 404, which is not retried."""
    return urllib.error.HTTPError(url, 404, "Not Found", email.message.Message(), io.BytesIO(b""))


def _api_commit(sha: str, *, verified: bool, reason: str) -> dict:
    return {
        "sha": sha,
        "commit": {"verification": {"verified": verified, "reason": reason}},
        "author": {"login": "alice"},
        "committer": {"login": "alice"},
    }


def make_urlopen(shas: dict[str, str]) -> Callable:
    """A stand-in for urllib.request.urlopen that answers only the fixture's URLs."""

    def fake_urlopen(request: urllib.request.Request, timeout: float | None = None) -> FakeResponse:
        url = request.full_url
        if f"/repos/{FULL_NAME}/commits?" in url:
            page = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["page"]
            commits = [
                _api_commit(shas["first"], verified=True, reason="valid"),
                _api_commit(shas["second"], verified=False, reason="unsigned"),
            ]
            return FakeResponse(url, commits if page == ["1"] else [])
        if "/activity?" in url:
            push = {
                "ref": f"refs/heads/{BRANCH}",
                "before": "1" * 40,
                "after": shas["fourth"],
                "timestamp": "2020-04-02T00:00:00Z",
                "actor": {"login": "mallory"},
            }
            return FakeResponse(url, [push])
        if "/visits/" in url:
            visit = {"visit": 1, "date": "2020-06-01T00:00:00+00:00", "type": "git", "status": "full"}
            return FakeResponse(url, [visit | {"snapshot": SNAPSHOT_ID}])
        if f"/snapshot/{SNAPSHOT_ID}/" in url:
            branches = {
                "refs/tags/v1.0": {"target": "0" * 40, "target_type": "release"},
                "refs/tags/gone": {"target": "2" * 40, "target_type": "release"},
                f"refs/heads/{BRANCH}": {"target": shas["first"], "target_type": "revision"},
            }
            return FakeResponse(url, {"branches": branches})
        raise not_found(url)

    return fake_urlopen


def history_config() -> dict:
    """The shipped default config: what load_config() gives with no user config."""
    path = Path(__file__).resolve().parent.parent / "config" / "default-config.json"
    config = json.loads(path.read_text(encoding="utf-8"))
    return {key: value for key, value in config.items() if not key.startswith("_")}
