"""Load the checkpoints' findings and normalise them."""

from __future__ import annotations

from repo_risk.core import Run
from repo_risk.handoff.checkpoints import CHECKPOINTS, DEEP_ONLY, load_checkpoint
from repo_risk.pipeline.score.constants import CONF, GATES, REQS, SEV_POINTS, VALID_STATUS
from repo_risk.pipeline.score.evidence import verify_evidence


def deep_mode(run: Run) -> bool:
    """Whether the run was collected in deep mode."""
    return ((run.read("collect_status.json", {}) or {}).get("mode") or {}).get("mode") == "deep"


def load_findings(run: Run) -> tuple[dict, list]:
    """Each checkpoint's findings JSON, and the problems found reading them."""
    by_checkpoint, problems = {}, []
    deep = deep_mode(run)
    for checkpoint in CHECKPOINTS:
        path = run.findings / f"{checkpoint}.json"
        if checkpoint in DEEP_ONLY and not deep and not path.is_file():
            continue
        if not path.is_file():
            problems.append(f"{checkpoint}: no findings file (checkpoint did not complete)")
            continue
        loaded = load_checkpoint(path)
        if loaded.problem:
            problems.append(f"{checkpoint}: {loaded.problem}")
            continue
        by_checkpoint[checkpoint] = loaded.report
    return by_checkpoint, problems


# ------------------------------------------------------------------ findings


def _finding(run: Run, checkpoint: str, number: int, proposed: dict) -> dict:
    requirement = proposed.get("requirement")
    requirement = requirement if requirement in REQS else CHECKPOINTS[checkpoint][0]
    severity = str(proposed.get("severity", "info")).lower()
    severity = severity if severity in SEV_POINTS else "info"
    confidence = str(proposed.get("confidence", "medium")).lower()
    confidence = confidence if confidence in CONF else "medium"
    evidence = [verify_evidence(run, item) for item in proposed.get("evidence") or [] if isinstance(item, dict)]
    file_evidence = [item for item in evidence if item.get("type") in ("file", "data")]
    verified = any(item["verified"] for item in evidence)
    notes = []
    if file_evidence and not any(item["verified"] for item in file_evidence):
        confidence = "low"
        notes.append("cited file evidence could not be verified; confidence lowered")
    elif not evidence and severity in ("critical", "high"):
        confidence = "low"
        notes.append("no evidence cited; confidence lowered")
    gate = proposed.get("hard_gate") if proposed.get("hard_gate") in GATES else None
    gate_candidate = None
    if gate and not (verified and confidence in ("high", "medium") and severity in ("critical", "high")):
        notes.append(
            f"hard gate '{gate}' proposed but not accepted (needs verified evidence, high/medium confidence, "
            "high/critical severity)"
        )
        gate_candidate, gate = gate, None
    return {
        "id": proposed.get("id") or f"{checkpoint}-{number}",
        "checkpoint": checkpoint,
        "requirement": requirement,
        "title": str(proposed.get("title", ""))[:200],
        "severity": severity,
        "confidence": confidence,
        "status": proposed.get("status") if proposed.get("status") in VALID_STATUS else "flagged",
        "hard_gate": gate,
        "hard_gate_candidate": gate_candidate,
        "evidence": evidence,
        "verified": verified,
        "rationale": str(proposed.get("rationale", ""))[:2500],
        "recommendation": str(proposed.get("recommendation", ""))[:1200],
        "notes": notes,
    }


def collect_findings(run: Run, by_checkpoint: dict) -> tuple[list, dict, list, list]:
    """The findings, requirement statuses, unassessable items and injection attempts of all checkpoints."""
    findings, req_status, unassessable, injections = [], {requirement: [] for requirement in REQS}, [], []
    for checkpoint, checkpoint_report in by_checkpoint.items():
        for requirement, status in (checkpoint_report.get("requirements_assessed") or {}).items():
            if requirement in REQS and status in VALID_STATUS:
                req_status[requirement].append(status)
        for item in checkpoint_report.get("unassessable") or []:
            unassessable.append(
                {"checkpoint": checkpoint, **item}
                if isinstance(item, dict)
                else {"checkpoint": checkpoint, "reason": str(item)}
            )
        for attempt in checkpoint_report.get("injection_attempts") or []:
            details = attempt if isinstance(attempt, dict) else {"detail": str(attempt)}
            injections.append({"checkpoint": checkpoint, **details})
        for number, proposed in enumerate(checkpoint_report.get("findings") or [], start=1):
            if isinstance(proposed, dict):
                findings.append(_finding(run, checkpoint, number, proposed))
    return findings, req_status, unassessable, injections


def _system_finding(finding_id: str, title: str, severity: str, evidence: list) -> dict:
    return {
        "id": finding_id,
        "checkpoint": "system",
        "requirement": "R3",
        "title": title,
        "severity": severity,
        "confidence": "high",
        "status": "flagged",
        "hard_gate": None,
        "hard_gate_candidate": None,
        "evidence": evidence,
        "verified": True,
        "rationale": "",
        "recommendation": "",
        "notes": [],
    }


def system_findings(intel: dict, injections: list) -> list:
    """Findings the scorer raises itself: past malware releases and injection attempts."""
    findings = []
    past_malware = intel.get("historical_malware_in_project") or []
    if past_malware:
        osv_links = [
            {"type": "url", "url": f"https://osv.dev/vulnerability/{hit['id']}", "verified": True}
            for hit in past_malware
            if str(hit.get("id", "")).startswith("MAL-")
        ][:3]
        findings.append(
            _system_finding(
                "SYS-HIST",
                "An earlier release of this project was published with malware",
                "medium",
                [{"type": "data", "ref": "data/intel.json", "verified": True, "check": "deterministic"}, *osv_links],
            )
            | {
                "rationale": "; ".join(
                    f"{hit['id']} ({(hit.get('published') or '')[:10]}): {hit.get('summary')}"
                    for hit in past_malware[:5]
                )
                + ". The version you would install today is not affected, but a past compromise shows the publishing "
                "path was breakable; check what changed since (2FA, trusted publishing, provenance).",
                "recommendation": "Pin versions with integrity hashes and avoid the affected versions; prefer releases "
                "with provenance.",
            }
        )
    if injections:
        findings.append(
            _system_finding(
                "SYS-INJ",
                "Repository or web content tried to instruct the AI analysis",
                "high",
                [{"type": "data", "ref": "findings/", "verified": True}],
            )
            | {
                "rationale": f"{len(injections)} prompt-injection attempt(s) reported by checkpoints. Legitimate "
                "projects rarely address security scanners or AI reviewers; treat as a manipulation attempt until "
                "explained.",
                "recommendation": "Review the cited passages manually.",
            }
        )
    return findings
