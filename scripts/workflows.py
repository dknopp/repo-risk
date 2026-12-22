"""Checkpoint D/C data: GitHub Actions workflow risk, read as text.

Flags the patterns behind the 2024-2026 CI compromises (tj-actions, Ultralytics, Nx,
Trivy): pull_request_target / workflow_run triggers, checkout of untrusted PR code in
privileged contexts, untrusted ${{ github.event.* }} expressions inside run: steps,
actions referenced by mutable tag instead of full commit SHA, broad token permissions,
self-hosted runners, cache use in privileged workflows, and publish steps.

Usage: python -I workflows.py <run_dir>
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import log, main_guard, read_text, run_from_argv, walk_files  # noqa: E402

UNTRUSTED_EXPR = re.compile(
    r"\$\{\{\s*github\.(event\.(issue\.(title|body)|pull_request\.(title|body|head\.(ref|label))|comment\.body"
    r"|review\.body|"
    r"review_comment\.body|pages\.[^}]*page_name|commits\.[^}]*\.(message|author\.(name|email))"
    r"|head_commit\.(message|author\.(name|email))|"
    r"discussion\.(title|body)|workflow_run\.(head_branch|head_commit\.message|display_title))|head_ref)\s*\}\}"
)
USES = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^\s'\"#]+)", re.M)
SHA = re.compile(r"@[0-9a-f]{40}$")
FIRST_PARTY = re.compile(r"^(actions|github)/")
TRIGGERS = re.compile(
    r"^\s*(pull_request_target|workflow_run|issue_comment|pull_request_review_comment|issues|discussion_comment"
    r"|push|pull_request|release|schedule|workflow_dispatch)\s*:",
    re.M,
)
PRIVILEGED_TRIGGERS = {
    "pull_request_target",
    "workflow_run",
    "issue_comment",
    "pull_request_review_comment",
    "issues",
    "discussion_comment",
}
RUN_START = re.compile(r"^\s*-?\s*run:\s*")
STEP_KEY = re.compile(r"^\s*-?\s*(uses|with|name|if|env|id):")
UNTRUSTED_CHECKOUT = re.compile(
    r"ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|refs/pull/"
)
SELF_HOSTED = re.compile(r"runs-on:.*self-hosted")
CACHE = re.compile(r"uses:\s*actions/cache|cache:\s*['\"]?(npm|yarn|pnpm|pip|poetry|gradle|maven)")
PUBLISH = re.compile(
    r"(npm|pnpm|yarn)\s+publish|twine\s+upload|pypa/gh-action-pypi-publish|cargo\s+publish|gem\s+push|docker\s+push"
    r"|goreleaser"
)
SECRET = re.compile(r"secrets\.(NPM_TOKEN|PYPI|NODE_AUTH_TOKEN|GH_PAT|PAT|CARGO_REGISTRY_TOKEN|.*_TOKEN)")
WORKFLOW_FILE = re.compile(r"^\.github/(workflows/[^/]+\.ya?ml|actions/.+/action\.ya?ml)$")
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _triggers(text: str) -> set:
    triggers = set(TRIGGERS.findall(text))
    inline = re.search(r"^on:\s*\[([^\]]*)\]", text, re.M) or re.search(r"^on:\s*([a-z_]+)\s*$", text, re.M)
    if inline:
        triggers |= {trigger.strip() for trigger in inline.group(1).split(",")}
    return triggers


def _line_findings(line: str, number: int, triggers: set, *, privileged: bool, in_run: bool) -> list:
    findings = []
    match = UNTRUSTED_EXPR.search(line)
    if match and (in_run or "run:" in line or "script:" in line):
        findings.append(
            {
                "type": "script_injection",
                "line": number,
                "severity": "high" if privileged else "medium",
                "detail": f"untrusted expression {match.group(0)} expanded inside a script",
            }
        )
    if privileged and UNTRUSTED_CHECKOUT.search(line):
        findings.append(
            {
                "type": "untrusted_checkout_in_privileged_workflow",
                "line": number,
                "severity": "critical",
                "detail": "checks out pull-request code in a privileged trigger (pwn request pattern)",
            }
        )
    if SELF_HOSTED.search(line):
        findings.append(
            {
                "type": "self_hosted_runner",
                "line": number,
                "severity": "medium" if privileged or "pull_request" in triggers else "low",
                "detail": "self-hosted runner (persistent machine; risky with untrusted triggers)",
            }
        )
    if privileged and CACHE.search(line):
        findings.append(
            {
                "type": "cache_in_privileged_workflow",
                "line": number,
                "severity": "medium",
                "detail": "cache used in a privileged workflow (cache poisoning path, cf. Ultralytics)",
            }
        )
    if PUBLISH.search(line):
        findings.append({"type": "publish_step", "line": number, "severity": "info", "detail": line.strip()[:160]})
    if SECRET.search(line) and privileged:
        findings.append(
            {
                "type": "secret_in_privileged_workflow",
                "line": number,
                "severity": "high",
                "detail": "secret exposed to a workflow triggered by untrusted events",
            }
        )
    return findings


def _unpinned(text: str) -> list:
    unpinned = []
    for match in USES.finditer(text):
        ref = match.group(1)
        if ref.startswith(("./", "docker://")):
            continue
        if not SHA.search(ref):
            line = text[: match.start()].count("\n") + 1
            unpinned.append({"action": ref, "line": line, "first_party": bool(FIRST_PARTY.match(ref))})
    return unpinned


def analyse(rel: str, text: str) -> dict:
    """Risky triggers, script injection, untrusted checkouts, unpinned actions and more in one workflow file."""
    triggers = _triggers(text)
    privileged = bool(triggers & PRIVILEGED_TRIGGERS)
    findings = []
    in_run = False
    for number, line in enumerate(text.splitlines(), 1):
        if RUN_START.match(line):
            in_run = True
        elif STEP_KEY.match(line):
            in_run = False
        findings += _line_findings(line, number, triggers, privileged=privileged, in_run=in_run)
    unpinned = _unpinned(text)
    permissions = re.findall(r"^\s*permissions:\s*(.*)$", text, re.M)
    if any("write-all" in value for value in permissions):
        findings.append(
            {
                "type": "write_all_permissions",
                "line": None,
                "severity": "high" if privileged else "medium",
                "detail": "permissions: write-all",
            }
        )
    return {
        "file": rel,
        "triggers": sorted(triggers),
        "privileged_trigger": privileged,
        "declares_permissions": bool(permissions),
        "findings": findings,
        "unpinned_actions": unpinned,
        "unpinned_third_party": [action for action in unpinned if not action["first_party"]],
    }


@main_guard
def main() -> None:
    """Analyse every GitHub Actions workflow and action file and write data/workflows.json."""
    run = run_from_argv(__doc__)
    results = []
    if Path(run.src).is_dir():
        results = [
            analyse(rel, read_text(run.src / rel))
            for rel in walk_files(run.src)
            if WORKFLOW_FILE.match(rel) or rel in ("action.yml", "action.yaml")
        ]
    worst = max(
        (SEVERITY_RANK[finding["severity"]] for analysis in results for finding in analysis["findings"]), default=0
    )
    workflows_report = {
        "workflow_files": len(results),
        "workflows": results,
        "summary": {
            "privileged_workflows": [analysis["file"] for analysis in results if analysis["privileged_trigger"]],
            "third_party_actions_not_sha_pinned": sum(len(analysis["unpinned_third_party"]) for analysis in results),
            "workflows_without_permissions_block": [
                analysis["file"]
                for analysis in results
                if not analysis["declares_permissions"] and analysis["file"].startswith(".github/workflows")
            ],
            "worst_severity": next(name for name, rank in SEVERITY_RANK.items() if rank == worst) if results else None,
        },
        "notes": "Text-level analysis; YAML anchors and reusable workflows are not expanded.",
    }
    run.write("workflows.json", workflows_report)
    log(f"workflows: {len(results)} files, worst={workflows_report['summary']['worst_severity']}")


if __name__ == "__main__":
    main()
