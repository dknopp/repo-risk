"""Checkpoint D/C data: GitHub Actions workflow risk, read as text.

Flags the patterns behind the 2024-2026 CI compromises (tj-actions, Ultralytics, Nx,
Trivy): pull_request_target / workflow_run triggers, checkout of untrusted PR code in
privileged contexts, untrusted ${{ github.event.* }} expressions inside run: steps,
actions referenced by mutable tag instead of full commit SHA, broad token permissions,
self-hosted runners, cache use in privileged workflows, and publish steps.

Usage: python -I workflows.py <run_dir>
"""
from __future__ import annotations

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Run, log, main_guard, read_text, run_from_argv, walk_files  # noqa: E402

UNTRUSTED_EXPR = re.compile(r"\$\{\{\s*github\.(event\.(issue\.(title|body)|pull_request\.(title|body|head\.(ref|label))|comment\.body|review\.body|"
                            r"review_comment\.body|pages\.[^}]*page_name|commits\.[^}]*\.(message|author\.(name|email))|head_commit\.(message|author\.(name|email))|"
                            r"discussion\.(title|body)|workflow_run\.(head_branch|head_commit\.message|display_title))|head_ref)\s*\}\}")
USES = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^\s'\"#]+)", re.M)
SHA = re.compile(r"@[0-9a-f]{40}$")
FIRST_PARTY = re.compile(r"^(actions|github)/")


def analyse(rel: str, text: str) -> dict:
    triggers = set(re.findall(r"^\s*(pull_request_target|workflow_run|issue_comment|pull_request_review_comment|issues|discussion_comment|push|pull_request|release|schedule|workflow_dispatch)\s*:", text, re.M))
    inline = re.search(r"^on:\s*\[([^\]]*)\]", text, re.M) or re.search(r"^on:\s*([a-z_]+)\s*$", text, re.M)
    if inline:
        triggers |= {t.strip() for t in inline.group(1).split(",")}
    privileged = bool(triggers & {"pull_request_target", "workflow_run", "issue_comment", "pull_request_review_comment", "issues", "discussion_comment"})
    findings = []
    lines = text.splitlines()
    in_run = False
    for i, ln in enumerate(lines, 1):
        if re.match(r"^\s*-?\s*run:\s*", ln):
            in_run = True
        elif re.match(r"^\s*-?\s*(uses|with|name|if|env|id):", ln):
            in_run = False
        m = UNTRUSTED_EXPR.search(ln)
        if m and (in_run or "run:" in ln or "script:" in ln):
            findings.append({"type": "script_injection", "line": i, "severity": "high" if privileged else "medium",
                             "detail": f"untrusted expression {m.group(0)} expanded inside a script"})
        if privileged and re.search(r"ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|refs/pull/", ln):
            findings.append({"type": "untrusted_checkout_in_privileged_workflow", "line": i, "severity": "critical",
                             "detail": "checks out pull-request code in a privileged trigger (pwn request pattern)"})
        if re.search(r"runs-on:.*self-hosted", ln):
            findings.append({"type": "self_hosted_runner", "line": i, "severity": "medium" if privileged or "pull_request" in triggers else "low",
                             "detail": "self-hosted runner (persistent machine; risky with untrusted triggers)"})
        if privileged and re.search(r"uses:\s*actions/cache|cache:\s*['\"]?(npm|yarn|pnpm|pip|poetry|gradle|maven)", ln):
            findings.append({"type": "cache_in_privileged_workflow", "line": i, "severity": "medium",
                             "detail": "cache used in a privileged workflow (cache poisoning path, cf. Ultralytics)"})
        if re.search(r"(npm|pnpm|yarn)\s+publish|twine\s+upload|pypa/gh-action-pypi-publish|cargo\s+publish|gem\s+push|docker\s+push|goreleaser", ln):
            findings.append({"type": "publish_step", "line": i, "severity": "info", "detail": ln.strip()[:160]})
        if re.search(r"secrets\.(NPM_TOKEN|PYPI|NODE_AUTH_TOKEN|GH_PAT|PAT|CARGO_REGISTRY_TOKEN|.*_TOKEN)", ln) and privileged:
            findings.append({"type": "secret_in_privileged_workflow", "line": i, "severity": "high",
                             "detail": "secret exposed to a workflow triggered by untrusted events"})
    unpinned = []
    for m in USES.finditer(text):
        ref = m.group(1)
        if ref.startswith(("./", "docker://")):
            continue
        if not SHA.search(ref):
            line = text[:m.start()].count("\n") + 1
            unpinned.append({"action": ref, "line": line, "first_party": bool(FIRST_PARTY.match(ref))})
    perms = re.findall(r"^\s*permissions:\s*(.*)$", text, re.M)
    write_all = any("write-all" in p for p in perms)
    if write_all:
        findings.append({"type": "write_all_permissions", "line": None, "severity": "high" if privileged else "medium", "detail": "permissions: write-all"})
    return {"file": rel, "triggers": sorted(triggers), "privileged_trigger": privileged,
            "declares_permissions": bool(perms), "findings": findings,
            "unpinned_actions": unpinned, "unpinned_third_party": [u for u in unpinned if not u["first_party"]]}


@main_guard
def main() -> None:
    run = run_from_argv(__doc__)
    results = []
    if os.path.isdir(run.src):
        for rel in walk_files(run.src):
            if re.match(r"^\.github/(workflows/[^/]+\.ya?ml|actions/.+/action\.ya?ml)$", rel) or rel in ("action.yml", "action.yaml"):
                results.append(analyse(rel, read_text(os.path.join(run.src, rel))))
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    worst = max((sev_rank[f["severity"]] for r in results for f in r["findings"]), default=0)
    out = {"workflow_files": len(results), "workflows": results,
           "summary": {"privileged_workflows": [r["file"] for r in results if r["privileged_trigger"]],
                       "third_party_actions_not_sha_pinned": sum(len(r["unpinned_third_party"]) for r in results),
                       "workflows_without_permissions_block": [r["file"] for r in results if not r["declares_permissions"] and r["file"].startswith(".github/workflows")],
                       "worst_severity": [k for k, v in sev_rank.items() if v == worst][0] if results else None},
           "notes": "Text-level analysis; YAML anchors and reusable workflows are not expanded."}
    run.write("workflows.json", out)
    log(f"workflows: {len(results)} files, worst={out['summary']['worst_severity']}")


if __name__ == "__main__":
    main()
