"""deep_scan's dependency steps: Syft SBOMs with Grype over them, and govulncheck reachability."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from repo_risk.core import Status, read_text
from repo_risk.deep.sandbox import read_egress_log
from repo_risk.deep.scan.base import SandboxedStep
from repo_risk.deep.scan.constants import GO_ENV, GOVULNCHECK, GRYPE, SYFT, SYFT_ENV
from repo_risk.deep.scan.context import Deep, raw
from repo_risk.deep.scan.summaries import brief, parse_json, summarise_govulncheck, summarise_grype
from repo_risk.tools import Results


def _sbom_targets(deep: Deep) -> dict:
    targets = {"source": [(deep.run.src, "/scan/src", "ro")]}
    resolved = deep.run.root / "resolved"
    if resolved.is_dir():
        targets["source"].append((resolved, "/scan/resolved", "ro"))
    consumer_dirs = [item["files_dir"] for item in deep.consumer_trees()]
    if consumer_dirs:
        targets["consumer"] = [
            (deep.run.root / files_dir, f"/scan/c{number}", "ro") for number, files_dir in enumerate(consumer_dirs)
        ]
    return targets


def _grype(deep: Deep, targets: dict, sbom_dir: Path, results: Results) -> None:
    grype_db = deep.sandbox.volume("grype-db", persistent=True)  # kept between runs; updated in place
    grype_env = {**SYFT_ENV, "GRYPE_DB_CACHE_DIR": "/home/scanner/grype-db"}
    with deep.sandbox.egress(["grype_db"], "grype-db") as egress_log:
        update = deep.sandbox.run_tool(
            "grype-db-update",
            "tools",
            ["grype", "db", "update"],
            mounts=[(grype_db, "/home/scanner", "rw")],
            network="egress",
            env=grype_env,
            workdir="/tmp",
            timeout=1800,
        )
    summary: dict = {"db_update": {**brief(update), "egress": read_egress_log(egress_log)}}
    for name in targets:
        record = deep.sandbox.run_tool(
            f"grype-{name}",
            "tools",
            ["grype", f"sbom:/sbom/{name}.syft.json", "-o", "json", "-q"],
            mounts=[(sbom_dir, "/sbom", "ro"), (grype_db, "/home/scanner", "ro")],
            env={**grype_env, "GRYPE_DB_AUTO_UPDATE": "false"},
            workdir="/tmp",
            timeout=deep.timeout,
        )
        summary[name] = {**brief(record), **summarise_grype(deep.output(record), deep.dev_lookup())}
    results.payload["grype"] = summary


class SyftGrypeStep(SandboxedStep):
    """Syft SBOMs of the source and consumer trees, then Grype over each SBOM (deep.tools.grype)."""

    label = "syft/grype"
    config_key = "syft"

    def __init__(self) -> None:
        super().__init__(
            "syft_grype",
            "SBOMs of the source, resolved lockfiles and consumer trees, and a second vulnerability matcher",
            long_running=True,
            sources=(SYFT, GRYPE),
        )

    def scan(self, deep: Deep, results: Results) -> None:
        """Syft per target, then Grype when it is switched on."""
        targets = _sbom_targets(deep)
        sbom_dir = deep.work / "sbom"
        sbom_dir.mkdir(parents=True, exist_ok=True)
        summary: dict = {}
        for name, mounts in targets.items():
            # the source SBOM includes dev dependencies: they run on maintainer machines and in CI
            include_dev = "true" if name == "source" else "false"
            record = deep.sandbox.run_tool(
                f"syft-{name}",
                "tools",
                ["syft", "scan", "dir:/scan", "-q", "--exclude", "./**/.git/**"]
                + ["-o", f"cyclonedx-json=/out/{name}.cdx.json", "-o", f"syft-json=/out/{name}.syft.json"],
                mounts=[*mounts, (sbom_dir, "/out", "rw")],
                env={**SYFT_ENV, "SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES": include_dev},
                workdir="/tmp",
                timeout=deep.timeout,
            )
            sbom = parse_json(read_text(sbom_dir / f"{name}.syft.json", 256 << 20)) or {}
            artifacts = sbom.get("artifacts") or []
            summary[name] = {
                **brief(record),
                "sbom_cyclonedx": f"deep/sbom/{name}.cdx.json",
                "packages": len(artifacts),
                "by_type": dict(Counter(artifact.get("type") for artifact in artifacts).most_common(12)),
            }
        results.payload["syft"] = summary
        if deep.enabled("grype"):
            _grype(deep, targets, sbom_dir, results)


class GovulncheckStep(SandboxedStep):
    """govulncheck call-graph reachability for up to five resolved Go modules."""

    label = "govulncheck"
    config_key = "govulncheck"

    def __init__(self) -> None:
        super().__init__(
            "govulncheck", "Call-graph reachability of Go vulnerabilities", long_running=True, sources=(GOVULNCHECK,)
        )

    def scan(self, deep: Deep, results: Results) -> None:
        """One run per resolved Go module, with the module cache the resolve tier filled."""
        items = [
            item
            for item in deep.resolve.get("items") or []
            if item.get("ecosystem") == "Go" and item.get("status") == Status.OK
        ]
        if not items:
            return
        summary = {}
        cache = items[0]["module_cache_volume"]
        for item in items[:5]:
            module_dir = Path(item["manifest"]).parent.as_posix()
            module_dir = "" if module_dir == "." else module_dir
            with deep.sandbox.egress(["go"], f"govuln-{len(summary)}") as egress_log:
                record = deep.sandbox.run_tool(
                    f"govulncheck-{len(summary)}",
                    "go",
                    ["govulncheck", "-format", "json", "./..."],
                    mounts=[(deep.run.src, "/src", "ro"), (cache, "/home/scanner", "ro")],
                    network="egress",
                    env=GO_ENV,
                    workdir=f"/src/{module_dir}" if module_dir else "/src",
                    timeout=deep.timeout,
                    ok_codes=(0, 3),
                )
            summary[module_dir or "."] = {
                **brief(record),
                **summarise_govulncheck(raw(deep.run, record)),
                "egress": read_egress_log(egress_log),
            }
        results.payload["govulncheck"] = summary
