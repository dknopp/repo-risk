"""The checkpoint subagents, and loading the findings files they return."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from repo_risk.core.validation import ValidationIssue, validate

CHECKPOINTS = {
    "advisories": ["R7", "R3", "R1"],
    "dependencies": ["R1", "R5"],
    "code_malware": ["R3"],
    "commit_forensics": ["R2"],
    "stability": ["R4"],
    "contributors": ["R8"],
    "reputation": ["R6"],
    "sbom": ["R1", "R7"],
    "release_diff": ["R3", "R2"],
}
DEEP_ONLY = {"sbom", "release_diff"}
CHECKPOINT_SCHEMA = "findings/checkpoint.schema.json"
PROBLEM_ISSUES = 5


def extract_json(text: str) -> Any:
    """The JSON object in an agent's message, which may carry prose or a code fence around it."""
    match = re.search(r"\{.*\}", text, re.S)
    return json.loads(match.group(0) if match else text)


@dataclass
class CheckpointFile:
    """A loaded findings file: its report, or why it cannot be used."""

    report: dict | None = None
    problem: str | None = None
    issues: list[ValidationIssue] = field(default_factory=list)


def load_checkpoint(path: Path) -> CheckpointFile:
    """Read one findings file and check it against the output contract. The problem text is safe to print."""
    try:
        report = extract_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as error:
        return CheckpointFile(problem=f"unreadable findings JSON ({error})")
    issues = validate(report, CHECKPOINT_SCHEMA).issues
    if issues:
        briefs = "; ".join(issue.brief() for issue in issues[:PROBLEM_ISSUES])
        return CheckpointFile(problem=f"findings JSON does not match the schema ({briefs})", issues=issues)
    return CheckpointFile(report=report)
