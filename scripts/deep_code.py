"""Deep mode: the code-analysis tools (malcontent, capa, GuardDog, zizmor, poutine, Opengrep, ScanCode, scc).

Each runner takes the scan's Deep context from deep_scan.py, runs its tool in the sandbox and
records a summary. Project-controlled suppression files and inline ignores are disabled.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from common import Status, read_text
from deep_summaries import (
    brief,
    parse_json,
    safe_label,
    summarise_capa,
    summarise_guarddog,
    summarise_malcontent,
    summarise_malcontent_diff,
    summarise_opengrep,
    summarise_poutine,
    summarise_scancode,
    summarise_zizmor,
)
from sandbox import read_egress_log

if TYPE_CHECKING:
    from deep_scan import Deep

TEST_GLOBS = [
    "test",
    "tests",
    "__tests__",
    "fixtures",
    "fixture",
    "testdata",
    "examples",
    "example",
    "node_modules",
    "vendor",
]
EXECUTABLE_KINDS = ("ELF executable", "PE/Windows executable", "Mach-O")
MAX_CAPA_BYTES = 60 << 20
OPENGREP_LANGUAGES = {
    ".js": ["javascript"],
    ".mjs": ["javascript"],
    ".cjs": ["javascript"],
    ".ts": ["typescript", "javascript"],
    ".tsx": ["typescript"],
    ".py": ["python"],
    ".go": ["go"],
    ".java": ["java"],
    ".kt": ["kotlin"],
    ".rb": ["ruby"],
    ".php": ["php"],
    ".c": ["c"],
    ".cpp": ["c"],
    ".rs": ["rust"],
    ".cs": ["csharp"],
    ".scala": ["scala"],
    ".sh": ["bash"],
    ".swift": ["swift"],
}


# ---------------------------------------------------------------- malcontent


def malcontent(deep: Deep) -> None:
    """Capability analysis of the source and consumer trees, and the diff between the last two releases."""
    if not deep.enabled("malcontent"):
        return
    summary: dict = {}
    flags = ["--format", "json", "--min-risk", "medium"]
    record = deep.sandbox.run_tool(
        "malcontent-src",
        "malcontent",
        [*flags, "analyze", "/src"],
        mounts=deep.src_mount,
        timeout=deep.timeout,
        ok_codes=(0, 1),
    )
    summary["source"] = {**brief(record), **summarise_malcontent(deep.output(record))}
    for item in deep.consumer_trees():
        record = deep.sandbox.run_tool(
            f"malcontent-consumer-{safe_label(item.get('package', 'consumer'))}",
            "malcontent",
            [*flags, "analyze", "/scan"],
            mounts=[(deep.run.root / item["files_dir"], "/scan", "ro")],
            timeout=deep.timeout,
            ok_codes=(0, 1),
        )
        summary[f"consumer {item.get('package')}"] = {**brief(record), **summarise_malcontent(deep.output(record))}
    for pair in deep.release_pairs():
        record = deep.sandbox.run_tool(
            f"malcontent-diff-{pair['label']}",
            "malcontent",
            ["--format", "json", "--min-risk", "low", "diff", "/prev", "/cur"],
            mounts=[(pair["prev"], "/prev", "ro"), (pair["cur"], "/cur", "ro")],
            timeout=deep.timeout,
            ok_codes=(0, 1),
        )
        summary[f"diff {pair['label']}"] = {
            **brief(record),
            "previous": pair["prev_version"],
            "current": pair["cur_version"],
            **summarise_malcontent_diff(deep.output(record)),
        }
    deep.put("malcontent", summary)


# ---------------------------------------------------------------- capa


def capa(deep: Deep) -> None:
    """capa capabilities of the executables bundled in the source tree."""
    if not deep.enabled("capa"):
        return
    inventory = deep.run.read("inventory.json", {}) or {}
    executables = [
        binary
        for binary in inventory.get("binary_files") or []
        if binary.get("kind") in EXECUTABLE_KINDS and binary.get("bytes", 0) < MAX_CAPA_BYTES
    ][: int(deep.deep.get("max_capa_binaries", 15))]
    summary = {}
    for number, binary in enumerate(executables):
        record = deep.sandbox.run_tool(
            f"capa-{number}",
            "tools",
            ["capa", "-j", f"/src/{binary['path']}"],
            mounts=deep.src_mount,
            workdir="/tmp",
            timeout=600,
            ok_codes=tuple(range(15)),
        )
        summary[binary["path"]] = {**brief(record), **summarise_capa(deep.output(record))}
    deep.put("capa", {"binaries_analysed": len(executables), "results": summary})


# ---------------------------------------------------------------- GuardDog


def _guarddog_ecosystems(deep: Deep) -> list[str]:
    def has(*names: str) -> bool:
        return any((deep.run.src / name).exists() for name in names)

    return [
        ecosystem
        for ecosystem, present in (
            ("npm", has("package.json")),
            ("pypi", has("pyproject.toml", "setup.py", "setup.cfg")),
            ("go", has("go.mod")),
            ("github_action", has("action.yml", "action.yaml")),
        )
        if present
    ]


def _guarddog_scan(deep: Deep, name: str, ecosystem: str, mounts: list, path: str) -> dict:
    record = deep.sandbox.run_tool(
        name,
        "tools",
        ["guarddog", ecosystem, "scan", path, "--output-format", "json"],
        mounts=mounts,
        workdir="/tmp",
        timeout=deep.timeout,
        ok_codes=(0, 1),
        read_only=False,
    )
    return {**brief(record), **summarise_guarddog(deep.output(record))}


def _guarddog_verify(deep: Deep, summary: dict) -> None:
    # WHOIS lane: GuardDog's maintainer-email-domain rules look up domain registration dates.
    whois = bool(deep.deep.get("guarddog_whois", True))
    for item in deep.consumer_trees():
        files_dir = deep.run.root / item["files_dir"]
        if item.get("ecosystem") == "npm" and (files_dir / "package.json").is_file():
            ecosystem, kinds, target = "npm", ["npm", "guarddog"], "/w/package.json"
        elif item.get("ecosystem") == "PyPI" and (files_dir / "resolved.txt").is_file():
            ecosystem, kinds, target = "pypi", ["pypi", "guarddog"], "/w/resolved.txt"
        else:
            continue
        label = safe_label(item.get("package", "consumer"))
        with deep.sandbox.egress(kinds, f"guarddog-verify-{ecosystem}", whois=whois) as egress_log:
            record = deep.sandbox.run_tool(
                f"guarddog-verify-{ecosystem}-{label}",
                "tools",
                ["guarddog", ecosystem, "verify", target, "--output-format", "json"],
                mounts=[(files_dir, "/w", "ro")],
                network="egress",
                workdir="/tmp",
                timeout=int(deep.deep.get("guarddog_verify_timeout_seconds", 2400)),
                ok_codes=(0, 1),
                read_only=False,
            )
        summary[f"verify {item.get('package')}"] = {
            **brief(record),
            **summarise_guarddog(deep.output(record), whois),
            "egress": read_egress_log(egress_log),
        }


def guarddog(deep: Deep) -> None:
    """GuardDog malware heuristics on the source, the published artifacts and the consumer lockfiles."""
    if not deep.enabled("guarddog"):
        return
    summary: dict = {}
    for ecosystem in _guarddog_ecosystems(deep):
        summary[f"source {ecosystem}"] = _guarddog_scan(
            deep, f"guarddog-src-{ecosystem}", ecosystem, deep.src_mount, "/src"
        )
    for pair in deep.release_pairs():
        ecosystem = {"pypi": "pypi", "npm": "npm"}.get(pair["label"].split("-", 1)[0].lower())
        if ecosystem:
            summary[f"published {pair['label']} {pair['cur_version']}"] = _guarddog_scan(
                deep, f"guarddog-artifact-{pair['label']}", ecosystem, [(pair["cur"], "/art", "ro")], "/art"
            )
    if deep.deep.get("guarddog_verify_consumer_tree", True):
        _guarddog_verify(deep, summary)
    deep.put("guarddog", summary)


# ---------------------------------------------------------------- CI analysers


def ci_workflows(deep: Deep) -> None:
    """zizmor and poutine over the project's GitHub Actions workflows."""
    if not (deep.run.src / ".github").is_dir():
        deep.put("zizmor", {"status": Status.SKIPPED, "reason": "no .github directory"})
        return
    if deep.enabled("zizmor"):
        record = deep.sandbox.run_tool(
            "zizmor",
            "tools",
            ["zizmor", "--offline", "--no-config", "--no-ignores", "--persona", "auditor", "--format", "json", "/src"],
            mounts=deep.src_mount,
            workdir="/tmp",
            timeout=deep.timeout,
            ok_codes=tuple(range(20)),
        )
        deep.put("zizmor", {**brief(record), **summarise_zizmor(deep.output(record))})
    if deep.enabled("poutine"):
        script = (
            ": > /tmp/poutine.yml; poutine analyze_local /src --config /tmp/poutine.yml "
            "--format json --quiet --disable-version-check"
        )
        record = deep.sandbox.run_tool(
            "poutine",
            "tools",
            ["sh", "-c", script],
            mounts=deep.src_mount,
            workdir="/tmp",
            timeout=deep.timeout,
            ok_codes=(0, 10),
        )
        deep.put("poutine", {**brief(record), **summarise_poutine(deep.output(record))})


# ---------------------------------------------------------------- Opengrep


def opengrep(deep: Deep) -> None:
    """Opengrep SAST with the rule sets for the languages the inventory found."""
    if not deep.enabled("opengrep"):
        return
    inventory = deep.run.read("inventory.json", {}) or {}
    extensions = {
        entry.get("ext") if isinstance(entry, dict) else entry[0] for entry in inventory.get("top_extensions") or []
    }
    rule_sets = sorted({language for ext in extensions if ext for language in OPENGREP_LANGUAGES.get(ext, [])})
    if not rule_sets:
        deep.put("opengrep", {"status": Status.SKIPPED, "reason": "no supported language detected"})
        return
    configs = [flag for rule_set in rule_sets for flag in ("--config", f"/opt/opengrep-rules/{rule_set}")]
    excludes = [flag for glob in TEST_GLOBS for flag in ("--exclude", glob)]
    options = ["--json", "--disable-nosem", "--x-ignore-semgrepignore-files", "--severity", "ERROR"]
    options += ["--severity", "WARNING", "--timeout", "30", "--max-target-bytes", "2000000", "-j", "2"]
    record = deep.sandbox.run_tool(
        "opengrep",
        "tools",
        ["opengrep", "scan", *configs, *options, *excludes, "/src"],
        mounts=deep.src_mount,
        workdir="/tmp",
        timeout=deep.timeout,
        ok_codes=(0, 1, 2),
    )
    deep.put("opengrep", {**brief(record), "rule_sets": rule_sets, **summarise_opengrep(deep.output(record))})


# ---------------------------------------------------------------- ScanCode


def scancode(deep: Deep) -> None:
    """ScanCode license and copyright detection over the source tree."""
    if not deep.enabled("scancode"):
        return
    out_dir = deep.work / "scancode"
    out_dir.mkdir(parents=True, exist_ok=True)
    ignores = [flag for glob in ("*/node_modules/*", "*/.git/*", "*/vendor/*") for flag in ("--ignore", glob)]
    options = ["--license", "--copyright", "--info", "--classify", "--summary", "--license-clarity-score"]
    options += ["-n", str(deep.deep.get("cpus", 2)), "--timeout", "120"]
    record = deep.sandbox.run_tool(
        "scancode",
        "tools",
        ["scancode", *options, *ignores, "--json", "/out/scancode.json", "/src"],
        mounts=[*deep.src_mount, (out_dir, "/out", "rw")],
        workdir="/tmp",
        env={"SCANCODE_TEMP": "/tmp/sc"},
        timeout=int(deep.deep.get("scancode_timeout_seconds", 3600)),
        ok_codes=(0, 1),
    )
    report = parse_json(read_text(out_dir / "scancode.json", 512 << 20)) or {}
    deep.put("scancode", {**brief(record), "full_report": "deep/scancode/scancode.json", **summarise_scancode(report)})


# ---------------------------------------------------------------- scc


def scc(deep: Deep) -> None:
    """scc lines of code and complexity per language."""
    if not deep.enabled("scc"):
        return
    record = deep.sandbox.run_tool(
        "scc",
        "tools",
        ["scc", "--format", "json", "--no-cocomo", "--exclude-dir", ".git,node_modules,vendor", "/src"],
        mounts=deep.src_mount,
        workdir="/tmp",
        timeout=600,
    )
    languages = [
        {
            "language": entry.get("Name"),
            "files": entry.get("Count"),
            "code": entry.get("Code"),
            "comment": entry.get("Comment"),
            "complexity": entry.get("Complexity"),
        }
        for entry in deep.output(record) or []
        if isinstance(entry, dict)
    ]
    deep.put(
        "scc",
        {
            **brief(record),
            "languages": sorted(languages, key=lambda language: -(language["code"] or 0))[:20],
            "total_code_lines": sum(language["code"] or 0 for language in languages),
        },
    )
