"""A scan's run directory, and the statuses written into it."""

from __future__ import annotations

import json
from enum import StrEnum
from pathlib import Path
from typing import Any

from repo_risk.core.validation import checked_for_write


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

    def write(self, name: str, content: Any, schema: str | None = None) -> Path:
        """Write content as JSON to a data file; return its path.

        A file with a schema (schemas/data/<name>.schema.json, or the one given) is validated first: invalid
        content is replaced by an "invalid" record, with the original kept in data/invalid/.
        """
        path = self.data_path(name)
        write_json(path, checked_for_write(self.data_dir, name, content, schema))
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
    INVALID = "invalid"  # output failed its JSON Schema: unassessable
    ENGINE_UNAVAILABLE = "engine_unavailable"  # deep mode: no working Podman/Docker
