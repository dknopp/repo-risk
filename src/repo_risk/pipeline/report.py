"""Render a scored repo-risk assessment (data/scored.json) as the markdown report."""

from __future__ import annotations

import shutil
from pathlib import Path

from repo_risk.core import Run

SOURCES = (
    "OSV.dev; GitHub Advisory Database (CC-BY-4.0); deps.dev (CC-BY-4.0); OpenSSF Scorecard; CISA KEV; FIRST EPSS; "
    "Software Heritage; npm, PyPI and crates.io registries; Hacker News (Algolia API); Stack Exchange (CC BY-SA); "
    "GitHub REST API. This product uses data from these services but is not endorsed by them.\n"
)
STANDING_LIMITATIONS = [
    (
        "- Commit-forensics and contributor findings are leads for review, not proof. No reliable automated "
        "detector of malicious commits exists."
    ),
    (
        "- Contributor signals describe account behaviour on public GitHub only; they are governance indicators, "
        "not accusations about people."
    ),
    "- No code from the project was executed. Behaviour that only appears at runtime can be missed.\n",
]


def _evidence_md(evidence: dict) -> str:
    mark = "✓" if evidence.get("verified") else "✗"
    if evidence.get("type") == "url":
        return f"{mark} <{evidence.get('url')}>"
    location = evidence.get("path") or evidence.get("ref") or "?"
    if evidence.get("line_start"):
        location += f":{evidence['line_start']}"
        if evidence.get("line_end") and evidence["line_end"] != evidence["line_start"]:
            location += f"-{evidence['line_end']}"
    return f"{mark} `{location}`"


def _header(run: Run, scored: dict, summary: str) -> list[str]:
    target, overall = scored["target"], scored["overall"]
    lines = [
        f"# Repo risk assessment: {target['full_name']}\n",
        (
            f"Scanned `{target['ref']}` ({target['ref_type'].replace('_', ' ')}) at commit `{target['sha'][:12]}` "
            f"on {scored['generated_at'][:10]}. Run data: `{run.root}`.\n"
        ),
        f"## Overall: **{overall['rating']}** (score {overall['score']}/10, confidence {overall['confidence']})\n",
    ]
    if overall["hard_gates"]:
        lines.append("**Hard gates triggered** (any one forces High/Block):\n")
        for gate in overall["hard_gates"]:
            details = f"{gate.get('package') or ''} {gate.get('id') or ''} {gate.get('detail') or ''}"
            lines.append(f"- `{gate['gate']}`: {details}".rstrip())
        lines.append("")
    verdict = scored["license_verdict"]
    license_line = (
        f"**License for commercial use: {verdict['verdict']}.** Project license `{verdict['project_license']}` "
        f"({verdict['project_category'].replace('_', ' ')})."
    )
    if verdict["runtime_dependency_concerns"]:
        license_line += f" Runtime dependencies needing attention: {verdict['runtime_dependency_concerns']}."
    if verdict["unknown_runtime_dependency_licenses"]:
        license_line += f" {verdict['unknown_runtime_dependency_licenses']} runtime dependencies have unknown licenses."
    lines.append(license_line + " This is not legal advice.\n")
    lines += ["## Summary\n", summary + "\n"]
    return lines


def _scorecard(scored: dict) -> list[str]:
    lines = [
        "## Scorecard\n",
        "| | Requirement | Rating | Score | Flagged | Top finding |",
        "|---|---|---|---|---|---|",
    ]
    for requirement, value in scored["requirements"].items():
        shown_score = value["score"] if value["status"] != "unassessable" else "–"
        lines.append(
            f"| {requirement} | {value['name']} | {value['rating']} | {shown_score} | {value['flagged_findings']} "
            f"| {value['top_finding'] or '–'} |"
        )
    lines.append(
        "\nR5 is shown for completeness; it feeds the license verdict, not the security rating. "
        "R6 and R8 are capped below High.\n"
    )
    return lines


def _findings(scored: dict) -> list[str]:
    flagged = [finding for finding in scored["findings"] if finding["status"] == "flagged"]
    lines = [f"## Findings ({len(flagged)})\n"]
    if not flagged:
        lines.append("No flagged findings.\n")
    for finding in flagged:
        requirement = finding["requirement"]
        lines.append(f"### [{finding['severity'].upper()}] {finding['title']}\n")
        lines.append(
            f"{requirement} · {scored['requirements'][requirement]['name']} · confidence {finding['confidence']} "
            f"· checkpoint `{finding['checkpoint']}`"
            + (f" · **hard gate `{finding['hard_gate']}`**" if finding["hard_gate"] else "")
            + "\n"
        )
        if finding["rationale"]:
            lines.append(finding["rationale"] + "\n")
        if finding["evidence"]:
            lines.append("Evidence: " + "; ".join(_evidence_md(item) for item in finding["evidence"][:8]) + "\n")
        if finding["recommendation"]:
            lines.append(f"Recommendation: {finding['recommendation']}\n")
        lines += [f"> Note: {note}\n" for note in finding["notes"]]
    if scored["hard_gate_candidates"]:
        lines.append("## Needs human review\n")
        lines.append(
            "Signals that would be blocking if confirmed. Each has innocent explanations too (re-tagging a botched "
            "release, build outputs, CI-generated files).\n"
        )
        lines += [
            f"- `{candidate.get('type')}` {candidate.get('package') or ''} {candidate.get('version') or ''}: "
            f"{candidate.get('detail') or ''}".rstrip()
            for candidate in scored["hard_gate_candidates"][:40]
        ]
        lines.append("")
    return lines


def _coverage(scored: dict) -> list[str]:
    coverage = scored["coverage"]
    lines = ["## Coverage and limitations\n"]
    if coverage["failed_collectors"]:
        lines.append(
            f"- Collectors that failed (their areas are less certain): {', '.join(coverage['failed_collectors'])}."
        )
    if coverage.get("invalid_data_files"):
        lines.append(
            "- Data files that failed schema validation (their areas are unassessable): "
            f"{', '.join(coverage['invalid_data_files'])}."
        )
    if coverage["missing_scanners"]:
        lines.append(
            f"- Optional scanners not installed: {', '.join(coverage['missing_scanners'])}. "
            "Install them for more malware coverage (see README)."
        )
    lines += [f"- {problem}" for problem in coverage["checkpoint_problems"]]
    forensics = coverage["repo_forensics"]
    lines.append(f"- repo-forensics: {forensics.get('status')} (mode `{forensics.get('mode')}`).")
    if forensics.get("license_notice"):
        lines.append(f"  - {forensics['license_notice']}")
    for item in scored["unassessable"][:30]:
        requirement = ", " + item["requirement"] if item.get("requirement") else ""
        lines.append(f"- Unassessable ({item.get('checkpoint')}{requirement}): {item.get('reason')}")
    lines += STANDING_LIMITATIONS
    lines += ["## Sources\n", SOURCES]
    return lines


def render(run: Run, scored: dict, out_dir: str | Path | None) -> Path:
    """Write report.md into the run directory (and a dated copy plus scored.json into out_dir); return its path."""
    summary_path = run.findings / "summary.md"
    summary = (
        summary_path.read_text(encoding="utf-8").strip()
        if summary_path.is_file()
        else "_No analyst summary was produced._"
    )
    lines = _header(run, scored, summary) + _scorecard(scored) + _findings(scored) + _coverage(scored)
    report_path = run.root / "report.md"
    report_path.write_text("\n".join(lines), encoding="utf-8")
    if not out_dir:
        return report_path
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    target = scored["target"]
    dest = out_dir / f"{target['owner']}-{target['repo']}-{scored['generated_at'][:10]}.md"
    shutil.copyfile(report_path, dest)
    shutil.copyfile(run.data_path("scored.json"), dest.with_suffix(".json"))
    return dest
