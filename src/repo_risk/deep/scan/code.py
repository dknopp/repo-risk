"""deep_scan's code steps: zizmor and poutine on CI, Opengrep SAST, ScanCode licenses and scc size.

Project-controlled suppression files and inline ignores are disabled.
"""

from __future__ import annotations

from repo_risk.core import Status, read_text
from repo_risk.deep.scan.base import SandboxedStep
from repo_risk.deep.scan.constants import OPENGREP, OPENGREP_LANGUAGES, POUTINE, SCANCODE, SCC, TEST_GLOBS, ZIZMOR
from repo_risk.deep.scan.context import Deep
from repo_risk.deep.scan.summaries import (
    brief,
    parse_json,
    summarise_opengrep,
    summarise_poutine,
    summarise_scancode,
)
from repo_risk.source.workflows.zizmor_report import summarise_zizmor
from repo_risk.tools import Results


class CiStep(SandboxedStep):
    """zizmor and poutine over the project's GitHub Actions workflows (each has its own deep.tools switch)."""

    label = "ci"
    config_key = None

    def __init__(self) -> None:
        super().__init__(
            "ci", "GitHub Actions / CI supply-chain analysis", long_running=True, sources=(ZIZMOR, POUTINE)
        )

    def scan(self, deep: Deep, results: Results) -> None:
        """zizmor, then poutine; zizmor is recorded as skipped when there is no .github directory."""
        if not (deep.run.src / ".github").is_dir():
            results.payload["zizmor"] = {"status": Status.SKIPPED, "reason": "no .github directory"}
            return
        if deep.enabled("zizmor"):
            record = deep.sandbox.run_tool(
                "zizmor",
                "tools",
                [
                    "zizmor",
                    "--offline",
                    "--no-config",
                    "--no-ignores",
                    "--persona",
                    "auditor",
                    "--format",
                    "json",
                    "/src",
                ],
                mounts=deep.src_mount,
                workdir="/tmp",
                timeout=deep.timeout,
                ok_codes=tuple(range(20)),
            )
            results.payload["zizmor"] = {**brief(record), **summarise_zizmor(deep.output(record))}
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
            results.payload["poutine"] = {**brief(record), **summarise_poutine(deep.output(record))}


class OpengrepStep(SandboxedStep):
    """Opengrep SAST with the rule sets for the languages the inventory found."""

    label = "opengrep"
    config_key = "opengrep"

    def __init__(self) -> None:
        super().__init__("opengrep", "SAST with the open opengrep-rules set", long_running=True, sources=(OPENGREP,))

    def scan(self, deep: Deep, results: Results) -> None:
        """One run over /src with the matching rule sets; skipped when no supported language is present."""
        inventory = deep.run.read("inventory.json", {}) or {}
        extensions = {
            entry.get("ext") if isinstance(entry, dict) else entry[0] for entry in inventory.get("top_extensions") or []
        }
        rule_sets = sorted({language for ext in extensions if ext for language in OPENGREP_LANGUAGES.get(ext, [])})
        if not rule_sets:
            results.payload["opengrep"] = {"status": Status.SKIPPED, "reason": "no supported language detected"}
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
        results.payload["opengrep"] = {
            **brief(record),
            "rule_sets": rule_sets,
            **summarise_opengrep(deep.output(record)),
        }


class ScancodeStep(SandboxedStep):
    """ScanCode license and copyright detection over the source tree."""

    label = "scancode"
    config_key = "scancode"

    def __init__(self) -> None:
        super().__init__(
            "scancode", "File-level license and copyright detection", long_running=True, sources=(SCANCODE,)
        )

    def scan(self, deep: Deep, results: Results) -> None:
        """One run writing its full report under deep/scancode/."""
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
        results.payload["scancode"] = {
            **brief(record),
            "full_report": "deep/scancode/scancode.json",
            **summarise_scancode(report),
        }


class SccStep(SandboxedStep):
    """scc lines of code and complexity per language."""

    label = "scc"
    config_key = "scc"

    def __init__(self) -> None:
        super().__init__("scc", "Size and complexity", long_running=False, sources=(SCC,))

    def scan(self, deep: Deep, results: Results) -> None:
        """One run over /src; the 20 largest languages are kept."""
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
        results.payload["scc"] = {
            **brief(record),
            "languages": sorted(languages, key=lambda language: -(language["code"] or 0))[:20],
            "total_code_lines": sum(language["code"] or 0 for language in languages),
        }
