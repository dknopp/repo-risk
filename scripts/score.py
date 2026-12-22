"""Validate checkpoint findings, verify their evidence, score, and render the report.

Deterministic on purpose: an LLM proposes findings, this script decides what counts.
- Every file citation is re-checked (path inside the run dir, line range exists, quoted
  text present nearby). Unverifiable citations downgrade the finding's confidence.
- Hard gates force "High / Block": a known-malware hit from OSV/GitHub (deterministic),
  or an agent-confirmed gate (artifact code absent from the tag, install script added in a
  patch release, rewritten release tag, confirmed malicious code) backed by verified evidence.
- Missing data lowers confidence, never raises risk.
- Reputation (R6) and contributor (R8) signals are capped below "High": they raise review
  intensity but cannot by themselves condemn a project, and never clear code findings.
- License (R5) is reported as a separate commercial-use verdict, not as security risk.

The markdown report is rendered by report.py.

Usage:
  python -I score.py <run_dir>                     # validate + score -> data/scored.json
  python -I score.py <run_dir> --render [--out DIR] # also write report.md (uses findings/summary.md)
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import report  # noqa: E402
from common import Run, Status, load_config, long_path, now_iso, write_json  # noqa: E402

REQS = {
    "R1": "Supply chain",
    "R2": "Fraudulent / malicious commits",
    "R3": "Malware / spyware",
    "R4": "Project stability",
    "R5": "License commercial-friendliness",
    "R6": "Online reputation & reports",
    "R7": "Published security issues",
    "R8": "Contributor & maintainer governance",
}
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
SEV_POINTS = {"critical": 10.0, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.0}
CONF = {"high": 1.0, "medium": 0.8, "low": 0.5}
WEIGHT = {"R1": 1.0, "R2": 1.0, "R3": 1.0, "R7": 0.9, "R4": 0.6, "R6": 0.6, "R8": 0.6}
CAP = {"R6": 6.9, "R8": 6.9}
GATES = {
    "known_malware",
    "malicious_code_confirmed",
    "artifact_code_not_in_tag",
    "install_script_added_in_patch",
    "release_tag_rewritten",
}
VALID_STATUS = {"flagged", "clean", "unassessable"}
DEEP_ONLY = {"sbom", "release_diff"}
# band thresholds: the worst finding sets the band (see band())
MODERATE_FROM, ELEVATED_FROM, HIGH_FROM = 2.75, 6.5, 9
# share of requirements assessed (less penalties) needed for High and Medium confidence
HIGH_CONFIDENCE_FROM, MEDIUM_CONFIDENCE_FROM = 0.85, 0.6
LICENSE_VERDICTS = {
    "permissive": "Commercial-friendly",
    "weak_copyleft": "Commercial-friendly with obligations",
    "strong_copyleft": "Restrictive if distributed",
    "network_copyleft": "Restrictive (incl. SaaS)",
    "source_available": "Not open source: commercial restrictions",
    "non_commercial": "Commercial use not permitted",
    "unknown": "Unknown: needs review",
}
LICENSE_CONCERNS = ("strong_copyleft", "network_copyleft", "source_available", "non_commercial")


def band(score_value: float) -> str:
    """The rating band for a 0-10 score."""
    # calibrated so the worst finding sets the band: low-only -> Low, medium -> Moderate,
    # high -> Elevated, critical (high confidence) -> High; extra findings add at most +1
    if score_value < MODERATE_FROM:
        return "Low"
    if score_value < ELEVATED_FROM:
        return "Moderate"
    if score_value < HIGH_FROM:
        return "Elevated"
    return "High"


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
        try:
            text = path.read_text(encoding="utf-8")
            match = re.search(r"\{.*\}", text, re.S)
            checkpoint_report = json.loads(match.group(0) if match else text)
        except (OSError, ValueError) as error:
            problems.append(f"{checkpoint}: unreadable findings JSON ({error})")
            continue
        if not isinstance(checkpoint_report, dict) or not isinstance(checkpoint_report.get("findings", []), list):
            problems.append(f"{checkpoint}: findings JSON does not match the schema")
            continue
        by_checkpoint[checkpoint] = checkpoint_report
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


def _collect(run: Run, by_checkpoint: dict) -> tuple[list, dict, list, list]:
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


def _system_findings(intel: dict, injections: list) -> list:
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


def _hard_gates(intel: dict, findings: list) -> list:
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


def _gate_candidates(releases: dict, history: dict, findings: list) -> list:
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


# ------------------------------------------------------------------ scores


def _requirement_status(flagged: list, statuses: list) -> str:
    if flagged:
        return "flagged"
    if statuses and "clean" in statuses:
        return "clean"
    return "unassessable"


def _requirement_scores(findings: list, req_status: dict) -> dict:
    requirements = {}
    for requirement, name in REQS.items():
        flagged = [item for item in findings if item["requirement"] == requirement and item["status"] == "flagged"]
        points = sorted((SEV_POINTS[item["severity"]] * CONF[item["confidence"]] for item in flagged), reverse=True)
        value = min(10.0, points[0] + min(1.0, 0.1 * sum(points[1:]))) if points else 0.0
        value = min(value, CAP.get(requirement, 10.0))
        status = _requirement_status(flagged, req_status[requirement])
        top = max(flagged, key=lambda item: (SEV_POINTS[item["severity"]], CONF[item["confidence"]]), default=None)
        requirements[requirement] = {
            "name": name,
            "score": round(value, 1),
            "rating": band(value) if status != "unassessable" else "Unassessable",
            "status": status,
            "flagged_findings": len(flagged),
            "top_finding": top["title"] if top else None,
        }
    return requirements


def _confidence(requirements: dict, penalties: float) -> str:
    assessed = [requirement for requirement in REQS if requirements[requirement]["status"] != "unassessable"]
    points = len(assessed) / len(REQS) - penalties
    if points >= HIGH_CONFIDENCE_FROM:
        return "High"
    return "Medium" if points >= MEDIUM_CONFIDENCE_FROM else "Low"


def _license_verdict(licenses: dict, findings: list) -> dict:
    project = licenses.get("project") or {}
    category = project.get("category", "unknown")
    runtime = licenses.get("runtime_dependency_category_counts") or {}
    return {
        "project_license": project.get("spdx"),
        "project_category": category,
        "verdict": LICENSE_VERDICTS.get(category, "Unknown: needs review"),
        "runtime_dependency_concerns": {key: count for key, count in runtime.items() if key in LICENSE_CONCERNS},
        "unknown_runtime_dependency_licenses": runtime.get("unknown", 0),
        "agent_findings": [
            item["title"] for item in findings if item["requirement"] == "R5" and item["status"] == "flagged"
        ],
    }


def _coverage(run: Run, status: dict, problems: list) -> dict:
    deep = run.read("deep_scan.json", {}) or {}
    resolve = run.read("resolve.json", {}) or {}
    forensics = run.read("repo_forensics.json", {}) or {}
    mode = (status.get("mode") or {}).get("mode", "lite")
    scanners = run.read("scanners.json", {}) or {}
    return {
        "mode": mode,
        "deep_unavailable": (status.get("mode") or {}).get("deep_unavailable"),
        "deep_tools_run": sorted((deep.get("tools") or {}).keys()),
        "deep_tool_runs_not_ok": sorted(
            {
                record["tool"].split("-")[0]
                for record in deep.get("sandbox_runs") or []
                if record.get("status") != Status.OK
            }
        ),
        "deep_errors": (deep.get("errors") or []) + (resolve.get("errors") or []),
        "resolved_items": [
            {key: item.get(key) for key in ("kind", "ecosystem", "status", "reason")}
            | {"what": item.get("manifest") or item.get("manifest_dir") or item.get("package")}
            for item in resolve.get("items") or []
        ],
        "egress_denied": len(resolve.get("egress_denied") or []),
        "container_engine": (deep.get("engine") or {}),
        "failed_collectors": status.get("failed") or [],
        "missing_scanners": (scanners.get("missing") or []) if mode != "deep" else [],
        "checkpoint_problems": problems,
        "repo_forensics": {
            "status": forensics.get("status"),
            "mode": forensics.get("mode"),
            "license_notice": forensics.get("license_notice") if forensics.get("status") == Status.OK else None,
        },
    }


def score(run: Run) -> dict:
    """Validate and score every checkpoint's findings; write and return data/scored.json."""
    by_checkpoint, problems = load_findings(run)
    intel = run.read("intel.json", {}) or {}
    findings, req_status, unassessable, injections = _collect(run, by_checkpoint)
    gates = _hard_gates(intel, findings)
    findings += _system_findings(intel, injections)
    candidates = _gate_candidates(run.read("releases.json", {}) or {}, run.read("history.json", {}) or {}, findings)
    requirements = _requirement_scores(findings, req_status)
    weighted = {requirement: requirements[requirement]["score"] * WEIGHT[requirement] for requirement in WEIGHT}
    overall = max(weighted.values()) if weighted else 0.0
    coverage = _coverage(run, run.read("collect_status.json", {}) or {}, problems)
    penalties = (
        0.05 * len(coverage["failed_collectors"])
        + 0.03 * len(coverage["missing_scanners"])
        + 0.1 * len(problems)
        + 0.02 * len(coverage["deep_tool_runs_not_ok"])
    )
    scored = {
        "generated_at": now_iso(),
        "target": run.target,
        "overall": {
            "rating": "High (Block)" if gates else band(overall),
            "score": round(overall, 1),
            "confidence": _confidence(requirements, penalties),
            "hard_gates": gates,
        },
        "license_verdict": _license_verdict(run.read("licenses.json", {}) or {}, findings),
        "requirements": requirements,
        "findings": sorted(findings, key=lambda item: (-SEV_POINTS[item["severity"]], -CONF[item["confidence"]])),
        "hard_gate_candidates": candidates[:100],
        "injection_attempts": injections,
        "unassessable": unassessable,
        "coverage": coverage,
    }
    write_json(run.data_path("scored.json"), scored)
    return scored


def main() -> None:
    """Score a run and print the result; with --render, also write the report."""
    parser = argparse.ArgumentParser()
    parser.add_argument("run_dir")
    parser.add_argument("--render", action="store_true")
    parser.add_argument("--out", help="directory to copy the report into (default: config output_dir)")
    args = parser.parse_args()
    run = Run.create(args.run_dir)
    scored = score(run)
    summary = {
        "overall": scored["overall"],
        "license_verdict": scored["license_verdict"]["verdict"],
        "requirements": {
            requirement: f"{value['rating']} ({value['score']})"
            for requirement, value in scored["requirements"].items()
        },
        "flagged_findings": sum(1 for item in scored["findings"] if item["status"] == "flagged"),
        "hard_gate_candidates": len(scored["hard_gate_candidates"]),
        "checkpoint_problems": scored["coverage"]["checkpoint_problems"],
    }
    if args.render:
        out_dir = args.out or Path(load_config().get("output_dir", "./repo-risk-reports")).expanduser().resolve()
        summary["report"] = str(report.render(run, scored, out_dir))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
