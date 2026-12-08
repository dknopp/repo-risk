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

Usage:
  python -I score.py <run_dir>                     # validate + score -> data/scored.json
  python -I score.py <run_dir> --render [--out DIR] # also write report.md (uses findings/summary.md)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Run, load_config, log, now_iso, write_json, _long  # noqa: E402

REQS = {
    "R1": "Supply chain", "R2": "Fraudulent / malicious commits", "R3": "Malware / spyware", "R4": "Project stability",
    "R5": "License commercial-friendliness", "R6": "Online reputation & reports", "R7": "Published security issues",
    "R8": "Contributor & maintainer governance",
}
CHECKPOINTS = {
    "advisories": ["R7", "R3", "R1"], "dependencies": ["R1", "R5"], "code_malware": ["R3"], "commit_forensics": ["R2"],
    "stability": ["R4"], "contributors": ["R8"], "reputation": ["R6"],
    "sbom": ["R1", "R7"], "release_diff": ["R3", "R2"],
}
SEV_POINTS = {"critical": 10.0, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.0}
CONF = {"high": 1.0, "medium": 0.8, "low": 0.5}
WEIGHT = {"R1": 1.0, "R2": 1.0, "R3": 1.0, "R7": 0.9, "R4": 0.6, "R6": 0.6, "R8": 0.6}
CAP = {"R6": 6.9, "R8": 6.9}
GATES = {"known_malware", "malicious_code_confirmed", "artifact_code_not_in_tag", "install_script_added_in_patch", "release_tag_rewritten"}
VALID_STATUS = {"flagged", "clean", "unassessable"}


def band(score: float) -> str:
    # calibrated so the worst finding sets the band: low-only -> Low, medium -> Moderate,
    # high -> Elevated, critical (high confidence) -> High; extra findings add at most +1
    return "Low" if score < 2.75 else "Moderate" if score < 6.5 else "Elevated" if score < 9 else "High"


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s or "").strip().lower()


def verify_evidence(run: Run, ev: dict) -> dict:
    ev = dict(ev)
    typ = ev.get("type")
    if typ == "url":
        ev["verified"] = bool(re.match(r"^https://", str(ev.get("url", ""))))
        ev["check"] = "url format only"
        return ev
    rel = str(ev.get("path") or ev.get("ref") or "").split("#")[0].replace("\\", "/").lstrip("/")
    full = os.path.abspath(os.path.join(run.root, rel))
    if not rel or not full.startswith(run.root + os.sep) or not os.path.isfile(_long(full)):
        ev.update(verified=False, check="file not found in run directory")
        return ev
    if typ == "data" or (ev.get("line_start") is None and not ev.get("quote")):
        ev.update(verified=True, check="file exists")
        return ev
    with open(_long(full), "rb") as f:
        lines = f.read(16 << 20).decode("utf-8", "replace").splitlines()
    ls = int(ev.get("line_start") or 1)
    le = int(ev.get("line_end") or ls)
    if ls < 1 or ls > len(lines):
        ev.update(verified=False, check=f"line {ls} outside file ({len(lines)} lines)")
        return ev
    quote = _norm(ev.get("quote", ""))[:300]
    if quote:
        window = _norm(" ".join(lines[max(0, ls - 4): min(len(lines), le + 3)]))
        probe = quote[:120]
        if probe not in window:
            ev.update(verified=False, check="quoted text not found at cited lines")
            return ev
    ev.update(verified=True, check="path, lines and quote verified" if quote else "path and lines verified")
    return ev


DEEP_ONLY = {"sbom", "release_diff"}


def deep_mode(run: Run) -> bool:
    return ((run.read("collect_status.json", {}) or {}).get("mode") or {}).get("mode") == "deep"


def load_findings(run: Run) -> tuple[dict, list]:
    by_cp, problems = {}, []
    deep = deep_mode(run)
    for cp in CHECKPOINTS:
        p = os.path.join(run.findings, f"{cp}.json")
        if cp in DEEP_ONLY and not deep and not os.path.isfile(p):
            continue
        if not os.path.isfile(p):
            problems.append(f"{cp}: no findings file (checkpoint did not complete)")
            continue
        try:
            with open(p, encoding="utf-8") as f:
                txt = f.read()
            m = re.search(r"\{.*\}", txt, re.S)
            data = json.loads(m.group(0) if m else txt)
        except (OSError, ValueError) as e:
            problems.append(f"{cp}: unreadable findings JSON ({e})")
            continue
        if not isinstance(data, dict) or not isinstance(data.get("findings", []), list):
            problems.append(f"{cp}: findings JSON does not match the schema")
            continue
        by_cp[cp] = data
    return by_cp, problems


def score(run: Run) -> dict:
    by_cp, problems = load_findings(run)
    intel = run.read("intel.json", {}) or {}
    releases = run.read("releases.json", {}) or {}
    hist = run.read("history.json", {}) or {}
    lic = run.read("licenses.json", {}) or {}
    status = run.read("collect_status.json", {}) or {}
    scanners = run.read("scanners.json", {}) or {}
    rf = run.read("repo_forensics.json", {}) or {}

    findings, req_status, unassessable, injections = [], {r: [] for r in REQS}, [], []
    for cp, data in by_cp.items():
        for r, st in (data.get("requirements_assessed") or {}).items():
            if r in REQS and st in VALID_STATUS:
                req_status[r].append(st)
        for u in data.get("unassessable") or []:
            unassessable.append({"checkpoint": cp, **u} if isinstance(u, dict) else {"checkpoint": cp, "reason": str(u)})
        for inj in data.get("injection_attempts") or []:
            injections.append({"checkpoint": cp, **(inj if isinstance(inj, dict) else {"detail": str(inj)})})
        for i, f in enumerate(data.get("findings") or []):
            if not isinstance(f, dict):
                continue
            req = f.get("requirement") if f.get("requirement") in REQS else (CHECKPOINTS[cp][0])
            sev = str(f.get("severity", "info")).lower()
            sev = sev if sev in SEV_POINTS else "info"
            conf = str(f.get("confidence", "medium")).lower()
            conf = conf if conf in CONF else "medium"
            evs = [verify_evidence(run, e) for e in f.get("evidence") or [] if isinstance(e, dict)]
            file_evs = [e for e in evs if e.get("type") in ("file", "data")]
            verified = any(e["verified"] for e in evs)
            notes = []
            if file_evs and not any(e["verified"] for e in file_evs):
                conf = "low"
                notes.append("cited file evidence could not be verified; confidence lowered")
            elif not evs and sev in ("critical", "high"):
                conf = "low"
                notes.append("no evidence cited; confidence lowered")
            gate = f.get("hard_gate") if f.get("hard_gate") in GATES else None
            if gate and not (verified and conf in ("high", "medium") and sev in ("critical", "high")):
                notes.append(f"hard gate '{gate}' proposed but not accepted (needs verified evidence, high/medium confidence, high/critical severity)")
                gate_candidate, gate = gate, None
            else:
                gate_candidate = None
            findings.append({
                "id": f.get("id") or f"{cp}-{i + 1}", "checkpoint": cp, "requirement": req, "title": str(f.get("title", ""))[:200],
                "severity": sev, "confidence": conf, "status": f.get("status") if f.get("status") in VALID_STATUS else "flagged",
                "hard_gate": gate, "hard_gate_candidate": gate_candidate, "evidence": evs, "verified": verified,
                "rationale": str(f.get("rationale", ""))[:2500], "recommendation": str(f.get("recommendation", ""))[:1200],
                "notes": notes,
            })

    # deterministic hard gate: known malware in the project or its (non-test) dependencies
    gates = []
    for h in intel.get("malware_hits") or []:
        gates.append({"gate": "known_malware", "source": h.get("source"), "id": h.get("id"), "package": h.get("package"),
                      "detail": h.get("summary"), "deterministic": True})
    for f in findings:
        if f["hard_gate"]:
            gates.append({"gate": f["hard_gate"], "finding": f["id"], "detail": f["title"], "deterministic": False})
    hist_mal = intel.get("historical_malware_in_project") or []
    if hist_mal:
        findings.append({"id": "SYS-HIST", "checkpoint": "system", "requirement": "R3",
                         "title": "An earlier release of this project was published with malware",
                         "severity": "medium", "confidence": "high", "status": "flagged", "hard_gate": None, "hard_gate_candidate": None,
                         "evidence": [{"type": "data", "ref": "data/intel.json", "verified": True, "check": "deterministic"}]
                                     + [{"type": "url", "url": f"https://osv.dev/vulnerability/{h['id']}", "verified": True}
                                        for h in hist_mal if str(h.get("id", "")).startswith("MAL-")][:3],
                         "verified": True,
                         "rationale": "; ".join(f"{h['id']} ({(h.get('published') or '')[:10]}): {h.get('summary')}" for h in hist_mal[:5])
                                      + ". The version you would install today is not affected, but a past compromise shows the publishing "
                                        "path was breakable; check what changed since (2FA, trusted publishing, provenance).",
                         "recommendation": "Pin versions with integrity hashes and avoid the affected versions; prefer releases with provenance.",
                         "notes": []})
    if injections:
        findings.append({"id": "SYS-INJ", "checkpoint": "system", "requirement": "R3",
                         "title": "Repository or web content tried to instruct the AI analysis",
                         "severity": "high", "confidence": "high", "status": "flagged", "hard_gate": None, "hard_gate_candidate": None,
                         "evidence": [{"type": "data", "ref": "findings/", "verified": True}], "verified": True,
                         "rationale": f"{len(injections)} prompt-injection attempt(s) reported by checkpoints. Legitimate projects rarely address "
                                      "security scanners or AI reviewers; treat as a manipulation attempt until explained.",
                         "recommendation": "Review the cited passages manually.", "notes": []})

    candidates = list(releases.get("hard_gate_candidates") or [])
    swh = (hist.get("software_heritage") or {})
    for t in swh.get("rewritten_tags") or []:
        candidates.append({"type": "release_tag_rewritten", "detail": f"tag {t['tag']} changed target since the Software Heritage archive visit", **t})
    if swh.get("default_branch_rewritten"):
        candidates.append({"type": "history_rewritten", **swh["default_branch_rewritten"]})
    for f in findings:
        if f.get("hard_gate_candidate"):
            candidates.append({"type": f["hard_gate_candidate"], "finding": f["id"], "detail": f["title"]})

    # per-requirement scores
    reqs = {}
    for r, name in REQS.items():
        fl = [f for f in findings if f["requirement"] == r and f["status"] == "flagged"]
        pts = sorted((SEV_POINTS[f["severity"]] * CONF[f["confidence"]] for f in fl), reverse=True)
        s = min(10.0, pts[0] + min(1.0, 0.1 * sum(pts[1:]))) if pts else 0.0
        s = min(s, CAP.get(r, 10.0))
        sts = req_status[r]
        if fl:
            st = "flagged"
        elif sts and all(x == "unassessable" for x in sts):
            st = "unassessable"
        elif sts:
            st = "clean" if "clean" in sts else "unassessable"
        else:
            st = "unassessable"
        top = max(fl, key=lambda f: (SEV_POINTS[f["severity"]], CONF[f["confidence"]]), default=None)
        reqs[r] = {"name": name, "score": round(s, 1), "rating": band(s) if st != "unassessable" else "Unassessable",
                   "status": st, "flagged_findings": len(fl), "top_finding": top["title"] if top else None}

    sec = {r: reqs[r]["score"] * WEIGHT[r] for r in WEIGHT}
    overall = max(sec.values()) if sec else 0.0
    rating = "High (Block)" if gates else band(overall)

    # confidence
    assessed = [r for r in REQS if reqs[r]["status"] != "unassessable"]
    conf_points = len(assessed) / len(REQS)
    failed = status.get("failed") or []
    deep = run.read("deep_scan.json", {}) or {}
    resolve = run.read("resolve.json", {}) or {}
    mode = (status.get("mode") or {}).get("mode", "lite")
    missing_tools = (scanners.get("missing") or []) if mode != "deep" else []
    deep_failed = sorted({r["tool"].split("-")[0] for r in deep.get("sandbox_runs") or [] if r.get("status") != "ok"})
    conf_points -= 0.05 * len(failed) + 0.03 * len(missing_tools) + 0.1 * len(problems) + 0.02 * len(deep_failed)
    confidence = "High" if conf_points >= 0.85 else "Medium" if conf_points >= 0.6 else "Low"

    # license verdict
    proj = (lic.get("project") or {})
    pcat = proj.get("category", "unknown")
    rt = lic.get("runtime_dependency_category_counts") or {}
    verdict_map = {"permissive": "Commercial-friendly", "weak_copyleft": "Commercial-friendly with obligations",
                   "strong_copyleft": "Restrictive if distributed", "network_copyleft": "Restrictive (incl. SaaS)",
                   "source_available": "Not open source: commercial restrictions", "non_commercial": "Commercial use not permitted",
                   "unknown": "Unknown: needs review"}
    lic_verdict = verdict_map.get(pcat, "Unknown: needs review")
    dep_concerns = {k: v for k, v in rt.items() if k in ("strong_copyleft", "network_copyleft", "source_available", "non_commercial")}
    r5 = [f for f in findings if f["requirement"] == "R5" and f["status"] == "flagged"]

    out = {
        "generated_at": now_iso(), "target": run.target,
        "overall": {"rating": rating, "score": round(overall, 1), "confidence": confidence, "hard_gates": gates},
        "license_verdict": {"project_license": proj.get("spdx"), "project_category": pcat, "verdict": lic_verdict,
                            "runtime_dependency_concerns": dep_concerns,
                            "unknown_runtime_dependency_licenses": rt.get("unknown", 0),
                            "agent_findings": [f["title"] for f in r5]},
        "requirements": reqs, "findings": sorted(findings, key=lambda f: (-SEV_POINTS[f["severity"]], -CONF[f["confidence"]])),
        "hard_gate_candidates": candidates[:100], "injection_attempts": injections, "unassessable": unassessable,
        "coverage": {"mode": mode, "deep_unavailable": (status.get("mode") or {}).get("deep_unavailable"),
                     "deep_tools_run": sorted((deep.get("tools") or {}).keys()), "deep_tool_runs_not_ok": deep_failed,
                     "deep_errors": (deep.get("errors") or []) + (resolve.get("errors") or []),
                     "resolved_items": [{k: i.get(k) for k in ("kind", "ecosystem", "status", "reason")} | {
                         "what": i.get("manifest") or i.get("manifest_dir") or i.get("package")} for i in resolve.get("items") or []],
                     "egress_denied": len(resolve.get("egress_denied") or []),
                     "container_engine": (deep.get("engine") or {}),
                     "failed_collectors": failed, "missing_scanners": missing_tools, "checkpoint_problems": problems,
                     "repo_forensics": {"status": rf.get("status"), "mode": rf.get("mode"),
                                        "license_notice": rf.get("license_notice") if rf.get("status") == "ok" else None}},
    }
    write_json(run.data_path("scored.json"), out)
    return out


# ------------------------------------------------------------------ rendering

def _ev_md(e: dict) -> str:
    mark = "✓" if e.get("verified") else "✗"
    if e.get("type") == "url":
        return f"{mark} <{e.get('url')}>"
    loc = e.get("path") or e.get("ref") or "?"
    if e.get("line_start"):
        loc += f":{e['line_start']}" + (f"-{e['line_end']}" if e.get("line_end") and e["line_end"] != e["line_start"] else "")
    return f"{mark} `{loc}`"


def render(run: Run, s: dict, out_dir: str | None) -> str:
    t = s["target"]
    o = s["overall"]
    summary_p = os.path.join(run.findings, "summary.md")
    summary = open(summary_p, encoding="utf-8").read().strip() if os.path.isfile(summary_p) else "_No analyst summary was produced._"
    L = []
    L.append(f"# Repo risk assessment: {t['full_name']}\n")
    L.append(f"Scanned `{t['ref']}` ({t['ref_type'].replace('_', ' ')}) at commit `{t['sha'][:12]}` on {s['generated_at'][:10]}. "
             f"Run data: `{run.root}`.\n")
    L.append(f"## Overall: **{o['rating']}** (score {o['score']}/10, confidence {o['confidence']})\n")
    if o["hard_gates"]:
        L.append("**Hard gates triggered** (any one forces High/Block):\n")
        for g in o["hard_gates"]:
            L.append(f"- `{g['gate']}`: {g.get('package') or ''} {g.get('id') or ''} {g.get('detail') or ''}".rstrip())
        L.append("")
    lv = s["license_verdict"]
    L.append(f"**License for commercial use: {lv['verdict']}.** Project license `{lv['project_license']}` ({lv['project_category'].replace('_', ' ')})."
             + (f" Runtime dependencies needing attention: {lv['runtime_dependency_concerns']}." if lv["runtime_dependency_concerns"] else "")
             + (f" {lv['unknown_runtime_dependency_licenses']} runtime dependencies have unknown licenses." if lv["unknown_runtime_dependency_licenses"] else "")
             + " This is not legal advice.\n")
    L.append("## Summary\n")
    L.append(summary + "\n")
    L.append("## Scorecard\n")
    L.append("| | Requirement | Rating | Score | Flagged | Top finding |")
    L.append("|---|---|---|---|---|---|")
    for r, v in s["requirements"].items():
        L.append(f"| {r} | {v['name']} | {v['rating']} | {v['score'] if v['status'] != 'unassessable' else '–'} | {v['flagged_findings']} | {v['top_finding'] or '–'} |")
    L.append("\nR5 is shown for completeness; it feeds the license verdict, not the security rating. R6 and R8 are capped below High.\n")
    fl = [f for f in s["findings"] if f["status"] == "flagged"]
    L.append(f"## Findings ({len(fl)})\n")
    if not fl:
        L.append("No flagged findings.\n")
    for f in fl:
        L.append(f"### [{f['severity'].upper()}] {f['title']}\n")
        L.append(f"{f['requirement']} · {REQS[f['requirement']]} · confidence {f['confidence']} · checkpoint `{f['checkpoint']}`"
                 + (f" · **hard gate `{f['hard_gate']}`**" if f["hard_gate"] else "") + "\n")
        if f["rationale"]:
            L.append(f["rationale"] + "\n")
        if f["evidence"]:
            L.append("Evidence: " + "; ".join(_ev_md(e) for e in f["evidence"][:8]) + "\n")
        if f["recommendation"]:
            L.append(f"Recommendation: {f['recommendation']}\n")
        for n in f["notes"]:
            L.append(f"> Note: {n}\n")
    if s["hard_gate_candidates"]:
        L.append("## Needs human review\n")
        L.append("Signals that would be blocking if confirmed. Each has innocent explanations too (re-tagging a botched release, build outputs, CI-generated files).\n")
        for c in s["hard_gate_candidates"][:40]:
            L.append(f"- `{c.get('type')}` {c.get('package') or ''} {c.get('version') or ''}: {c.get('detail') or ''}".rstrip())
        L.append("")
    cov = s["coverage"]
    L.append("## Coverage and limitations\n")
    if cov["failed_collectors"]:
        L.append(f"- Collectors that failed (their areas are less certain): {', '.join(cov['failed_collectors'])}.")
    if cov["missing_scanners"]:
        L.append(f"- Optional scanners not installed: {', '.join(cov['missing_scanners'])}. Install them for more malware coverage (see README).")
    for p in cov["checkpoint_problems"]:
        L.append(f"- {p}")
    rf = cov["repo_forensics"]
    L.append(f"- repo-forensics: {rf.get('status')} (mode `{rf.get('mode')}`).")
    if rf.get("license_notice"):
        L.append(f"  - {rf['license_notice']}")
    for u in s["unassessable"][:30]:
        L.append(f"- Unassessable ({u.get('checkpoint')}{', ' + u['requirement'] if u.get('requirement') else ''}): {u.get('reason')}")
    L.append("- Commit-forensics and contributor findings are leads for review, not proof. No reliable automated detector of malicious commits exists.")
    L.append("- Contributor signals describe account behaviour on public GitHub only; they are governance indicators, not accusations about people.")
    L.append("- No code from the project was executed. Behaviour that only appears at runtime can be missed.\n")
    L.append("## Sources\n")
    L.append("OSV.dev; GitHub Advisory Database (CC-BY-4.0); deps.dev (CC-BY-4.0); OpenSSF Scorecard; CISA KEV; FIRST EPSS; "
             "Software Heritage; npm, PyPI and crates.io registries; Hacker News (Algolia API); Stack Exchange (CC BY-SA); "
             "GitHub REST API. This product uses data from these services but is not endorsed by them.\n")
    text = "\n".join(L)
    with open(os.path.join(run.root, "report.md"), "w", encoding="utf-8") as f:
        f.write(text)
    dest = None
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        stamp = s["generated_at"][:10]
        dest = os.path.join(out_dir, f"{t['owner']}-{t['repo']}-{stamp}.md")
        shutil.copyfile(os.path.join(run.root, "report.md"), dest)
        shutil.copyfile(run.data_path("scored.json"), dest[:-3] + ".json")
    return dest or os.path.join(run.root, "report.md")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir")
    ap.add_argument("--render", action="store_true")
    ap.add_argument("--out", help="directory to copy the report into (default: config output_dir)")
    a = ap.parse_args()
    run = Run(a.run_dir).ensure()
    s = score(run)
    res = {"overall": s["overall"], "license_verdict": s["license_verdict"]["verdict"],
           "requirements": {r: f"{v['rating']} ({v['score']})" for r, v in s["requirements"].items()},
           "flagged_findings": sum(1 for f in s["findings"] if f["status"] == "flagged"),
           "hard_gate_candidates": len(s["hard_gate_candidates"]), "checkpoint_problems": s["coverage"]["checkpoint_problems"]}
    if a.render:
        out_dir = a.out or os.path.abspath(os.path.expanduser(load_config().get("output_dir", "./repo-risk-reports")))
        res["report"] = render(run, s, out_dir)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
