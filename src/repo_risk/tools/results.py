"""The Results record every check returns, and the normalised findings in it."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from repo_risk.core import Run, Status, now_iso
from repo_risk.core.validation import RESULTS_SCHEMA, data_schema, invalid_record, to_plain
from repo_risk.core.validation import validate as check_schema

# The program name recorded as Results.tool for repo-risk's own (self-defined) checks
SELF_DEFINED_TOOL = "repo-risk"


class Severity(StrEnum):
    """Normalised severity of a finding, whatever scale the tool uses."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Location:
    """Where a finding is: a path relative to the source tree, and a 1-based line when known."""

    path: str
    line: int | None = None

    def to_json(self) -> dict[str, Any]:
        """The location as a JSON object."""
        return {"path": self.path, "line": self.line}


@dataclass(frozen=True)
class Finding:
    """One finding in a tool-independent shape."""

    id: str
    severity: Severity
    title: str
    location: Location | None
    evidence: str | None
    source_tool: str

    def to_json(self) -> dict[str, Any]:
        """The finding as a JSON object, the severity as its string value."""
        return {
            "id": self.id,
            "severity": str(self.severity),
            "title": self.title,
            "location": self.location.to_json() if self.location else None,
            "evidence": self.evidence,
            "source_tool": self.source_tool,
        }


# Statuses that leave a check unassessable: its absence of findings proves nothing
UNASSESSABLE: frozenset[Status] = frozenset(
    {
        Status.FAILED,
        Status.TIMEOUT,
        Status.ERROR,
        Status.NOT_INSTALLED,
        Status.NOT_FOUND,
        Status.REQUIRED_MISSING,
        Status.INVALID,
        Status.ENGINE_UNAVAILABLE,
    }
)
# Keys Results.to_json writes itself; a check's payload must not use them
ENVELOPE_KEYS = (
    "check",
    "status",
    "tool",
    "tool_version",
    "started",
    "finished",
    "artifacts",
    "errors",
    "normalized_findings",
)


@dataclass
class Results:
    """The outcome of one check, written to data/<check>.json.

    The status starts as ERROR: a result nobody finished is never clean. The payload holds the check's
    own keys, written at the top level of the JSON exactly as before the envelope existed. A check whose
    JSON already had a top-level `errors` list of strings moves it into `errors` (same key, same shape)
    instead of renaming it.
    """

    check: str
    tool: str
    status: Status = Status.ERROR
    tool_version: str | None = None
    started: str = field(default_factory=now_iso)
    finished: str | None = None
    findings: list[Finding] = field(default_factory=list)
    artifacts: list[str] = field(default_factory=list)  # POSIX paths relative to the run root
    errors: list[str] = field(default_factory=list)
    payload: dict[str, Any] = field(default_factory=dict)

    def finish(self, status: Status) -> Results:
        """Record the final status and the finish time; return self."""
        self.status = status
        self.finished = now_iso()
        return self

    @property
    def unassessable(self) -> bool:
        """True when the status means the check could not judge the project."""
        return self.status in UNASSESSABLE

    @property
    def schema(self) -> str:
        """The check's payload schema, or the bare envelope's while it has none."""
        return data_schema(f"{self.check}.json") or RESULTS_SCHEMA

    def to_json(self, *, validate: bool = True) -> dict[str, Any]:
        """The record agents read: the envelope, then the payload keys, then artifacts, errors and findings.

        A record that breaks the schema comes back as an "invalid" record instead, unless validate is False.
        """
        clashes = sorted(set(self.payload) & set(ENVELOPE_KEYS))
        if clashes:
            raise ValueError(f"{self.check}: payload keys clash with the Results envelope: {', '.join(clashes)}")
        record = {
            "check": self.check,
            "status": str(self.status),
            "tool": self.tool,
            "tool_version": self.tool_version,
            "started": self.started,
            "finished": self.finished,
            **self.payload,
            "artifacts": list(self.artifacts),
            "errors": list(self.errors),
            "normalized_findings": [finding.to_json() for finding in self.findings],
        }
        if validate:
            validation = check_schema(to_plain(record), self.schema)
            if validation.issues:
                return invalid_record(f"data/{self.check}.json", self.schema, validation, None)
        return record

    def write(self, run: Run) -> Path:
        """Write the record to data/<check>.json; return its path.

        Run.write does the validation, so that the original of an invalid record is kept.
        """
        return run.write(f"{self.check}.json", self.to_json(validate=False), schema=self.schema)
