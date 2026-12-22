"""Inventory sources: open-source tools that list a project's dependencies.

osv-scanner (Apache-2.0, built on OSV-Scalibr) is a pinned host tool (config/host-tools.json,
verified by host_tools.py). It reads lockfiles and manifests as data; manifests without a
lockfile (requirements.txt, Maven pom.xml, ...) are resolved through deps.dev, never by
running a package manager or build. It always runs with:
  --config <empty file of ours>  the project's own osv-scanner.toml cannot ignore or hide packages
  --no-ignore                    a .gitignore entry cannot hide a committed lockfile
  --no-call-analysis=all         Rust call analysis would run build scripts
If it is unavailable or fails, the record's status says so and the inventory is unassessable.
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Iterable
from typing import Any, Protocol

import host_tools
from common import Run, Status, load_config

from .model import SKIP_DIRS, Inventory
from .osv_report import add_report

OSV_SCANNER = "osv-scanner"
OSV_ARGS = [
    "scan",
    "source",
    "--no-ignore",
    "--all-packages",
    "--allow-no-lockfiles",
    "--no-call-analysis=all",
    "--format",
    "json",
    "--verbosity",
    "error",
]
# 0: no vulnerabilities, 1: vulnerabilities found (or some files failed extraction); anything else is a failure
OSV_OK_EXIT_CODES = (0, 1)
EXTRACTION_ERROR = "Error during extraction"
DEFAULT_TIMEOUT = 1200
MAX_RAW = 64 << 20


class InventorySource(Protocol):
    """A tool that lists dependencies into an Inventory and reports how its run went."""

    name: str

    def scan_tree(self, inventory: Inventory) -> tuple[dict[str, Any], list[str]]:
        """Inventory the whole source tree; return the run record and the lockfiles read."""
        ...

    def scan_lockfiles(self, inventory: Inventory, rels: Iterable[str], label: str) -> dict[str, Any]:
        """Inventory specific lockfiles inside the run directory; return the run record."""
        ...


class OsvScanner:
    """The pinned osv-scanner, run so the scanned project cannot change what it reports."""

    name = OSV_SCANNER

    def __init__(self, run: Run) -> None:
        self.run = run

    def scan_tree(self, inventory: Inventory) -> tuple[dict[str, Any], list[str]]:
        """osv-scanner over the whole source tree, skipping vendored and installed trees."""
        excludes = [arg for name in SKIP_DIRS for arg in ("--x-exclude", name)]
        record = self._run(["--recursive", *excludes, str(self.run.src)], "osv-scanner-source")
        report = record.pop("report", None)
        lockfiles = add_report(inventory, report, self.run.src) if report else []
        return record, lockfiles

    def scan_lockfiles(self, inventory: Inventory, rels: Iterable[str], label: str) -> dict[str, Any]:
        """osv-scanner over lockfiles inside the run directory (deep mode's generated lockfiles)."""
        targets = [arg for rel in rels for arg in ("--lockfile", str(self.run.root / rel))]
        if not targets:
            return {"status": Status.SKIPPED, "reason": "no lockfiles"}
        record = self._run(targets, label)
        report = record.pop("report", None)
        if report:
            add_report(inventory, report, self.run.root)
        return record

    def _run(self, targets: list[str], label: str) -> dict[str, Any]:
        """Run osv-scanner over targets; raw JSON goes to data/scanner_raw/<label>.json."""
        try:
            executable = host_tools.ensure(OSV_SCANNER)
        except host_tools.ToolError as error:
            return {"status": Status.NOT_INSTALLED, "error": str(error)}
        empty_config = self.run.tmp_dir / "osv-scanner-empty.toml"
        empty_config.write_text("", encoding="utf-8")
        command = [str(executable), *OSV_ARGS, "--config", str(empty_config), *targets]
        timeout = int(load_config().get("osv_scanner_timeout_seconds", DEFAULT_TIMEOUT))
        try:
            completed = subprocess.run(command, capture_output=True, timeout=timeout, cwd=self.run.tmp_dir, check=False)
        except subprocess.TimeoutExpired:
            return {"status": Status.TIMEOUT}
        except OSError as error:
            return {"status": Status.ERROR, "error": str(error)}
        return self._record(completed, label)

    def _record(self, completed: subprocess.CompletedProcess, label: str) -> dict[str, Any]:
        """The run record, with the parsed report under "report" when the run succeeded."""
        stdout_text = completed.stdout.decode("utf-8", "replace")
        raw_dir = self.run.data_dir / "scanner_raw"
        raw_dir.mkdir(parents=True, exist_ok=True)
        raw_output = raw_dir / f"{label}.json"
        raw_output.write_text(stdout_text[:MAX_RAW], encoding="utf-8")
        stderr_lines = completed.stderr.decode("utf-8", "replace").splitlines()
        record = {
            "version": host_tools.asset(OSV_SCANNER).version,
            "exit_code": completed.returncode,
            "raw_output": raw_output.relative_to(self.run.root).as_posix(),
            "extraction_errors": [line[:400] for line in stderr_lines if line.startswith(EXTRACTION_ERROR)][:200],
        }
        try:
            report = json.loads(stdout_text)
        except ValueError:
            report = None
        if not isinstance(report, dict) or completed.returncode not in OSV_OK_EXIT_CODES:
            return {**record, "status": Status.FAILED, "stderr_tail": "\n".join(stderr_lines)[-1500:]}
        return {**record, "status": Status.OK, "report": report}
