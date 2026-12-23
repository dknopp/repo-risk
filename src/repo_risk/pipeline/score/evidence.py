"""Re-check the citations of a finding against the run directory."""

from __future__ import annotations

import re
from pathlib import Path

from repo_risk.core import Run, long_path


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip().lower()


def verify_evidence(run: Run, evidence: dict) -> dict:
    """A copy of one evidence citation, marked verified or not with the check that decided it."""
    evidence = dict(evidence)
    kind = evidence.get("type")
    if kind == "url":
        evidence["verified"] = bool(re.match(r"^https://", str(evidence.get("url", ""))))
        evidence["check"] = "url format only"
        return evidence
    rel = str(evidence.get("path") or evidence.get("ref") or "").split("#")[0].replace("\\", "/").lstrip("/")
    full = (run.root / rel).resolve()
    if not rel or full == run.root or not full.is_relative_to(run.root) or not Path(long_path(full)).is_file():
        evidence.update(verified=False, check="file not found in run directory")
        return evidence
    if kind == "data" or (evidence.get("line_start") is None and not evidence.get("quote")):
        evidence.update(verified=True, check="file exists")
        return evidence
    with Path(long_path(full)).open("rb") as evidence_file:
        lines = evidence_file.read(16 << 20).decode("utf-8", "replace").splitlines()
    line_start = int(evidence.get("line_start") or 1)
    line_end = int(evidence.get("line_end") or line_start)
    if line_start < 1 or line_start > len(lines):
        evidence.update(verified=False, check=f"line {line_start} outside file ({len(lines)} lines)")
        return evidence
    quote = _norm(evidence.get("quote", ""))[:300]
    if quote:
        window = _norm(" ".join(lines[max(0, line_start - 4) : min(len(lines), line_end + 3)]))
        if quote[:120] not in window:
            evidence.update(verified=False, check="quoted text not found at cited lines")
            return evidence
    evidence.update(verified=True, check="path, lines and quote verified" if quote else "path and lines verified")
    return evidence
