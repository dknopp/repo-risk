"""Deep mode: turn each scanner's raw output into the compact summary recorded in deep_scan.json.

Pure functions over parsed tool output; nothing here runs a tool or touches the network.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Iterator
from typing import Any

from common import Status

# malcontent risk scores: 2 = medium, 3 = high or critical
MEDIUM_RISK_SCORE = 2
HIGH_RISK_SCORE = 3
GRYPE_SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Negligible": 4, "Unknown": 5}
ZIZMOR_SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3, "Unknown": 4}
LEAK_FIELDS = ("RuleID", "File", "StartLine", "Commit", "Date", "Author", "Description", "Entropy")


# -------------------------------------------------------------------- JSON helpers


def parse_json(text: str) -> Any:
    """The JSON value in a tool's output, or the first one when a trailer follows; None if there is none."""
    text = text.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        # first JSON value on the stream (some tools print a trailer)
        try:
            value, _ = json.JSONDecoder().raw_decode(text[text.index("{") if "{" in text else 0 :])
        except ValueError:
            return None
        return value


def jsonl_stream(text: str) -> Iterator:
    """Every JSON object in a stream of concatenated objects, skipping anything between them."""
    decoder, position, length = json.JSONDecoder(), 0, len(text)
    while position < length:
        start = text.find("{", position)
        if start < 0:
            break
        try:
            value, end = decoder.raw_decode(text, start)
        except ValueError:
            position = start + 1
            continue
        yield value
        position = end


# -------------------------------------------------------------------- summarisers


def brief(record: dict) -> dict:
    """The status fields of a sandbox run, with the stderr tail when it did not succeed."""
    fields = ("status", "exit_code", "seconds", "output", "truncated")
    summary = {field: record.get(field) for field in fields if record.get(field) is not None}
    if record.get("status") != Status.OK:
        summary["stderr_tail"] = record.get("stderr_tail", "")[-600:]
    return summary


def safe_label(text: str) -> str:
    """Text reduced to characters that are safe in container and file names."""
    return re.sub(r"[^A-Za-z0-9_.-]", "_", text)[:60]


def summarise_leaks(report: Any) -> list:
    """Betterleaks findings (already redacted by the tool)."""
    out = [
        {field: leak.get(field) for field in LEAK_FIELDS if leak.get(field) not in (None, "")}
        for leak in report or []
        if isinstance(leak, dict)
    ]
    return out[:300]


def _grype_match(match: dict, dev: dict) -> dict:
    vuln, artifact = match.get("vulnerability") or {}, match.get("artifact") or {}
    fix = vuln.get("fix") or {}
    epss = vuln.get("epss")
    return {
        "id": vuln.get("id"),
        "severity": vuln.get("severity"),
        "package": artifact.get("name"),
        "version": artifact.get("version"),
        "type": artifact.get("type"),
        "fix": (fix.get("versions") or [])[:3],
        "fix_state": fix.get("state"),
        "epss": ((epss or [{}])[0] or {}).get("epss") if isinstance(epss, list) else None,
        "kev": bool(vuln.get("knownExploited")),
        "related": [related.get("id") for related in match.get("relatedVulnerabilities") or []][:3],
        "locations": [location.get("path") for location in artifact.get("locations") or []][:3],
        "dev_only": dev.get((artifact.get("name"), artifact.get("version"))),
    }


def summarise_grype(report: Any, dev: dict | None = None) -> dict:
    """Grype matches, runtime dependencies first, most severe first."""
    if not isinstance(report, dict):
        return {"matches": []}
    dev = dev or {}
    matches = [_grype_match(match, dev) for match in report.get("matches") or []]
    matches.sort(
        key=lambda match: (
            bool(match["dev_only"]),
            GRYPE_SEVERITY_ORDER.get(match["severity"], 6),
            match["package"] or "",
        )
    )
    runtime = [match for match in matches if not match["dev_only"]]
    return {
        "match_count": len(matches),
        "by_severity": dict(Counter(match["severity"] for match in matches)),
        "runtime_match_count": len(runtime),
        "runtime_by_severity": dict(Counter(match["severity"] for match in runtime)),
        "matches": matches[:400],
        "note": "dev_only=true: only in development dependencies (run by maintainers and CI, not shipped).",
    }


def summarise_govulncheck(text: str) -> dict:
    """govulncheck findings split into vulnerabilities the code calls and ones it only imports or requires."""
    osv, called, imported = {}, {}, set()
    for message in jsonl_stream(text):
        if "osv" in message:
            entry = message["osv"]
            osv[entry.get("id")] = {"summary": entry.get("summary"), "aliases": entry.get("aliases")}
        finding = message.get("finding")
        if finding:
            trace = finding.get("trace") or []
            function = trace[0].get("function") if trace else None
            if function:
                called.setdefault(finding.get("osv"), []).append(
                    " <- ".join(f"{frame.get('package', '')}.{frame.get('function', '')}" for frame in trace[:4])
                )
            else:
                imported.add(finding.get("osv"))
    return {
        "reachable": [
            {"id": vuln_id, **osv.get(vuln_id, {}), "example_traces": sorted(set(traces))[:3]}
            for vuln_id, traces in called.items()
        ],
        "imported_or_required_but_not_called": sorted(vuln_id for vuln_id in imported - set(called) if vuln_id)[:200],
    }


def summarise_malcontent(report: Any) -> dict:
    """malcontent's flagged files: medium behaviours as counts, high and critical files in full."""
    files = []
    for path, entry in ((report or {}).get("Files") or {}).items():
        files.append(
            {
                "path": path,
                "risk": entry.get("RiskLevel"),
                "risk_score": entry.get("RiskScore"),
                "behaviors": [
                    {
                        "id": behavior.get("ID"),
                        "risk": behavior.get("RiskLevel"),
                        "description": behavior.get("Description"),
                        "match": (behavior.get("MatchStrings") or [])[:3],
                    }
                    for behavior in entry.get("Behaviors") or []
                    if (behavior.get("RiskScore") or 0) >= MEDIUM_RISK_SCORE
                ][:25],
            }
        )
    files.sort(key=lambda entry: -(entry["risk_score"] or 0))
    behaviors = Counter(behavior["id"] for entry in files for behavior in entry["behaviors"])
    high = [entry for entry in files if (entry["risk_score"] or 0) >= HIGH_RISK_SCORE]
    return {
        "files_flagged": len(files),
        "by_risk": dict(Counter(entry["risk"] for entry in files)),
        "medium_behaviours_seen": dict(behaviors.most_common(40)),
        "high_or_critical_files": high[:120],
        "note": "MEDIUM behaviours are listed only as counts; HIGH/CRITICAL files in full.",
    }


def _diff_side(kind: str, entries: dict) -> list:
    items = []
    for path, entry in entries.items():
        behaviors = entry.get("Behaviors") or []
        if kind == "Modified" and not behaviors and entry.get("RiskLevel") == entry.get("PreviousRiskLevel"):
            continue  # content changed, capabilities did not
        items.append(
            {
                "path": entry.get("Path") or path,
                "risk": entry.get("RiskLevel"),
                "previous_path": entry.get("PreviousRelPath"),
                "previous_risk": entry.get("PreviousRiskLevel"),
                "behaviors": [
                    {
                        "id": behavior.get("ID"),
                        "risk": behavior.get("RiskLevel"),
                        "description": behavior.get("Description"),
                        "diff": (behavior.get("DiffAdded") and "added")
                        or (behavior.get("DiffRemoved") and "removed")
                        or None,
                    }
                    for behavior in behaviors
                ][:30],
            }
        )
    return items[:150]


def summarise_malcontent_diff(report: Any) -> dict:
    """Files whose capabilities changed between two releases, and the behaviours that are new."""
    diff = (report or {}).get("Diff") or {}
    out = {kind.lower(): _diff_side(kind, diff.get(kind) or {}) for kind in ("Added", "Removed", "Modified")}
    new_behaviors = sorted(
        {
            (behavior["id"], behavior["risk"])
            for kind in ("added", "modified")
            for item in out.get(kind, [])
            for behavior in item["behaviors"]
            if behavior.get("diff") == "added" or kind == "added"
        }
    )[:150]
    out["new_behaviors"] = [{"id": behavior_id, "risk": risk} for behavior_id, risk in new_behaviors]
    return out


def summarise_capa(report: Any) -> dict:
    """capa's capabilities (library rules left out) and ATT&CK techniques for one binary."""
    if not isinstance(report, dict):
        return {}
    capabilities, attack = [], set()
    for name, rule in (report.get("rules") or {}).items():
        meta = rule.get("meta") or {}
        if meta.get("lib"):
            continue
        capabilities.append(name)
        for technique in meta.get("attack") or []:
            attack.add(f"{technique.get('tactic')}::{technique.get('technique')} {technique.get('id')}")
    return {
        "capabilities": sorted(capabilities)[:150],
        "attack": sorted(attack)[:60],
        "format": ((report.get("meta") or {}).get("analysis") or {}).get("format"),
    }


def _guarddog_verify(results: list, whois: bool) -> dict:
    deps = []
    errors: Counter = Counter()
    for entry in results:
        dep_report = (entry or {}).get("result") or {}
        hits = {rule: value for rule, value in (dep_report.get("results") or {}).items() if value}
        for rule in dep_report.get("errors") or {}:
            errors[rule] += 1
        if hits:
            deps.append(
                {
                    "dependency": entry.get("dependency"),
                    "version": entry.get("version"),
                    "issues": dep_report.get("issues"),
                    "rules_hit": {
                        rule: (value if isinstance(value, str) else value[:5] if isinstance(value, list) else value)
                        for rule, value in hits.items()
                    },
                }
            )
    return {
        "dependencies_checked": len(results),
        "dependencies_with_hits": deps[:200],
        "rules_that_could_not_run": dict(errors),
        "note": (
            "Email-domain rules ran through the sandbox's WHOIS lane (TCP 43 to whois.* servers only)."
            if whois
            else "Email-domain rules need WHOIS, which was turned off (deep.guarddog_whois); "
            "they are reported as errors."
        ),
    }


def summarise_guarddog(report: Any, whois: bool = False) -> dict:
    """GuardDog results: a `scan` report (one target) or a `verify` list (one result per dependency)."""
    if isinstance(report, list):
        return _guarddog_verify(report, whois)
    if not isinstance(report, dict):
        return {"issues": None}
    hits = {
        rule: value if isinstance(value, str) else (value[:15] if isinstance(value, list) else value)
        for rule, value in (report.get("results") or {}).items()
        if value
    }
    out = {"issues": report.get("issues"), "rules_hit": hits}
    if report.get("errors"):
        out["errors"] = {rule: str(error)[:200] for rule, error in list(report["errors"].items())[:10]}
    return out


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


def summarise_poutine(report: Any) -> dict:
    """poutine findings with their rule's level and title."""
    if not isinstance(report, dict):
        return {}
    rules = report.get("rules") or {}
    findings = []
    for finding in report.get("findings") or []:
        meta = finding.get("meta") or {}
        rule = rules.get(finding.get("rule_id")) or {}
        findings.append(
            {
                "rule": finding.get("rule_id"),
                "level": rule.get("level"),
                "title": rule.get("title"),
                "path": meta.get("path"),
                "line": meta.get("line"),
                "job": meta.get("job"),
                "details": str(meta.get("details") or "")[:200],
            }
        )
    return {"finding_count": len(findings), "findings": findings[:200]}


def summarise_opengrep(report: Any) -> dict:
    """Opengrep results, errors first, with counts by rule."""
    if not isinstance(report, dict):
        return {}
    results = []
    for finding in report.get("results") or []:
        extra = finding.get("extra") or {}
        results.append(
            {
                "rule": finding.get("check_id", "").split(".")[-1],
                "rule_full": finding.get("check_id"),
                "path": (finding.get("path") or "").removeprefix("/src/"),
                "line": (finding.get("start") or {}).get("line"),
                "severity": extra.get("severity"),
                "message": (extra.get("message") or "")[:240],
                "cwe": ((extra.get("metadata") or {}).get("cwe") or [None])[:2],
            }
        )
    results.sort(key=lambda entry: (entry["severity"] != "ERROR", entry["path"]))
    return {
        "result_count": len(results),
        "by_rule": dict(Counter(entry["rule"] for entry in results).most_common(30)),
        "results": results[:300],
        "errors": len(report.get("errors") or []),
    }


def summarise_scancode(report: dict) -> dict:
    """ScanCode's license expressions, the files whose license differs from the declared one, and holders."""
    files = report.get("files") or []
    expressions: Counter = Counter()
    per_file = []
    holders: Counter = Counter()
    for entry in files:
        if entry.get("type") != "file":
            continue
        expression = entry.get("detected_license_expression_spdx") or entry.get("detected_license_expression")
        if expression:
            expressions[expression] += 1
            per_file.append(
                {
                    "path": (entry.get("path") or "").split("/", 1)[-1],
                    "license": expression,
                    "is_legal": entry.get("is_legal"),
                    "is_key_file": entry.get("is_key_file"),
                }
            )
        for holder in entry.get("holders") or []:
            holders[holder.get("holder")] += 1
    summary = report.get("summary") or {}
    declared = summary.get("declared_license_expression")
    unusual = [
        item for item in per_file if declared and item["license"] and item["license"].lower() != str(declared).lower()
    ]
    return {
        "declared_license": declared,
        "license_clarity_score": (summary.get("license_clarity_score") or {}).get("score"),
        "license_expressions": dict(expressions.most_common(40)),
        "files_with_other_licenses": unusual[:200],
        "copyright_holders": dict(holders.most_common(25)),
        "files_scanned": len(files),
    }
