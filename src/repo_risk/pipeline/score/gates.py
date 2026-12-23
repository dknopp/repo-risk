"""Hard gates, and the candidates for them that need human review."""

from __future__ import annotations


def hard_gates(intel: dict, findings: list) -> list:
    """The gates that force High / Block."""
    # deterministic hard gate: known malware in the project or its (non-test) dependencies
    gates = [
        {
            "gate": "known_malware",
            "source": hit.get("source"),
            "id": hit.get("id"),
            "package": hit.get("package"),
            "detail": hit.get("summary"),
            "deterministic": True,
        }
        for hit in intel.get("malware_hits") or []
    ]
    gates += [
        {"gate": finding["hard_gate"], "finding": finding["id"], "detail": finding["title"], "deterministic": False}
        for finding in findings
        if finding["hard_gate"]
    ]
    return gates


def gate_candidates(releases: dict, history: dict, findings: list) -> list:
    """Signals that would block if a human confirmed them."""
    candidates = list(releases.get("hard_gate_candidates") or [])
    heritage = history.get("software_heritage") or {}
    for tag in heritage.get("rewritten_tags") or []:
        candidates.append(
            {
                "type": "release_tag_rewritten",
                "detail": f"tag {tag['tag']} changed target since the Software Heritage archive visit",
                **tag,
            }
        )
    if heritage.get("default_branch_rewritten"):
        candidates.append({"type": "history_rewritten", **heritage["default_branch_rewritten"]})
    candidates += [
        {"type": finding["hard_gate_candidate"], "finding": finding["id"], "detail": finding["title"]}
        for finding in findings
        if finding.get("hard_gate_candidate")
    ]
    return candidates
