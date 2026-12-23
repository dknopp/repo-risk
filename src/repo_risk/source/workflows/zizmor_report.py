"""zizmor's JSON report: the compact summary agents read, and normalised findings.

Pure functions over parsed output; nothing here runs zizmor. Deep mode (scripts/deep_summaries.py) uses the
same summary.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from repo_risk.source.workflows.constants import ZIZMOR_SEVERITIES, ZIZMOR_SEVERITY_ORDER
from repo_risk.tools import Finding, Location, Severity

__all__ = ["ZIZMOR_SEVERITY_ORDER", "relative_path", "summarise_zizmor", "to_findings", "worst_severity"]


def summarise_zizmor(report: Any) -> dict:
    """zizmor findings with file and line, most severe first."""
    items = report if isinstance(report, list) else (report or {}).get("findings") or []
    out = []
    for finding in items:
        if not isinstance(finding, dict):
            continue
        location = (finding.get("locations") or [{}])[0] or {}
        symbolic = location.get("symbolic") or {}
        local_key = (symbolic.get("key") or {}).get("Local") or {}
        file_key = local_key.get("given_path") or local_key.get("verbatim_path") or str(symbolic.get("key"))[:120]
        concrete = (location.get("concrete") or {}).get("location") or {}
        determinations = finding.get("determinations") or {}
        out.append(
            {
                "ident": finding.get("ident"),
                "severity": determinations.get("severity"),
                "confidence": determinations.get("confidence"),
                "desc": finding.get("desc"),
                "file": file_key.removeprefix("/src/"),
                "line": ((concrete.get("start_point") or {}).get("row") or 0) + 1,
            }
        )
    out.sort(key=lambda finding: ZIZMOR_SEVERITY_ORDER.get(finding["severity"], 5))
    return {
        "finding_count": len(out),
        "by_severity": dict(Counter(finding["severity"] for finding in out)),
        "findings": out[:200],
    }


def relative_path(path: str, src: Path) -> str:
    """A finding's file path relative to the source tree, with forward slashes."""
    text = path.replace("\\", "/")
    root = str(src).replace("\\", "/").rstrip("/") + "/"
    if text.lower().startswith(root.lower()):
        text = text[len(root) :]
    return text.removeprefix("./")


def worst_severity(by_severity: dict) -> str | None:
    """The most severe zizmor severity present, or None."""
    present = [name for name, count in by_severity.items() if count]
    return min(present, key=lambda name: ZIZMOR_SEVERITY_ORDER.get(name, 9), default=None)


def to_findings(summary_findings: list[dict]) -> list[Finding]:
    """The summary's findings in the tool-independent shape."""
    return [
        Finding(
            id=str(finding.get("ident")),
            severity=ZIZMOR_SEVERITIES.get(finding.get("severity") or "", Severity.UNKNOWN),
            title=finding.get("desc") or str(finding.get("ident")),
            location=Location(finding["file"], finding.get("line")) if finding.get("file") else None,
            evidence=f"confidence: {finding['confidence']}" if finding.get("confidence") else None,
            source_tool="zizmor",
        )
        for finding in summary_findings
    ]
