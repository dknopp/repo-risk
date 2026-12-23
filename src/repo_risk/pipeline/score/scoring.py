"""Bands, requirement scores, confidence and coverage: data/scored.json."""

from __future__ import annotations

from repo_risk.core import Run, Status, now_iso
from repo_risk.core.validation import is_invalid_record, unassessable_data_files
from repo_risk.pipeline.score.constants import (
    CAP,
    CONF,
    ELEVATED_FROM,
    HIGH_CONFIDENCE_FROM,
    HIGH_FROM,
    LICENSE_CONCERNS,
    LICENSE_VERDICTS,
    MEDIUM_CONFIDENCE_FROM,
    MODERATE_FROM,
    REQS,
    SEV_POINTS,
    WEIGHT,
)
from repo_risk.pipeline.score.findings import collect_findings, load_findings, system_findings
from repo_risk.pipeline.score.gates import gate_candidates, hard_gates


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
        # scored.json is this script's own output, rewritten below
        "invalid_data_files": [name for name in unassessable_data_files(run.data_dir) if name != "scored.json"],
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
    findings, req_status, unassessable, injections = collect_findings(run, by_checkpoint)
    gates = hard_gates(intel, findings)
    findings += system_findings(intel, injections)
    candidates = gate_candidates(run.read("releases.json", {}) or {}, run.read("history.json", {}) or {}, findings)
    requirements = _requirement_scores(findings, req_status)
    weighted = {requirement: requirements[requirement]["score"] * WEIGHT[requirement] for requirement in WEIGHT}
    overall = max(weighted.values()) if weighted else 0.0
    coverage = _coverage(run, run.read("collect_status.json", {}) or {}, problems)
    penalties = (
        0.05 * len(coverage["failed_collectors"])
        + 0.03 * len(coverage["missing_scanners"])
        + 0.1 * len(problems)
        + 0.05 * len(coverage["invalid_data_files"])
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
    run.write("scored.json", scored)
    if is_invalid_record(run.read("scored.json")):  # a scorer bug: never carry on silently
        raise SystemExit("scored.json failed schema validation; see data/scored.json and data/invalid/scored.json")
    return scored
