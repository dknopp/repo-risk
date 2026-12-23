"""What must hold before the checkpoint agents (lite, deep) or the scorer (score) read a run."""

from __future__ import annotations

import contextlib
import json
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from repo_risk.core import DEFAULT_CONFIG, PLUGIN_ROOT, USER_CONFIG, Run, log, write_json
from repo_risk.core.validation import (
    GENERIC_DATA_SCHEMA,
    INVALID_SCHEMA,
    Validation,
    ValidationIssue,
    data_schema,
    is_invalid_record,
    quarantine,
    validate,
)
from repo_risk.handoff.checkpoints import CHECKPOINTS, DEEP_ONLY, load_checkpoint
from repo_risk.resources import validate_resources
from repo_risk.resources.constants import REPORT_NAME, REPORT_PATH

HOST_TOOLS_CONFIG = PLUGIN_ROOT / "config" / "host-tools.json"
CONFIG_SCHEMA = "config/config.schema.json"
HOST_TOOLS_SCHEMA = "config/host-tools.schema.json"
CHECKPOINT_ISSUES = 10
# without these two a run cannot be judged at all
ESSENTIAL_FILES = ("target.json", "collect_status.json")


class Stage(StrEnum):
    """Which reader is about to get the run."""

    LITE = "lite"
    DEEP = "deep"
    SCORE = "score"


@dataclass(frozen=True)
class ConfigPaths:
    """The config files a run reads."""

    default: Path = DEFAULT_CONFIG
    user: Path = USER_CONFIG
    host_tools: Path = HOST_TOOLS_CONFIG


@dataclass
class HandoffReport:
    """The outcome of one validation, as validate.py prints it. Holds no text from the scanned project."""

    stage: Stage | None
    stop: bool = False
    problems: list[str] = field(default_factory=list)  # why the run must stop
    quarantined: list[str] = field(default_factory=list)  # data files replaced by an invalid record this time
    unassessable: list[str] = field(default_factory=list)  # every data file that is an invalid record
    invalid_checkpoints: dict[str, list[str]] = field(default_factory=dict)
    missing_checkpoints: list[str] = field(default_factory=list)
    checked: int = 0
    resources: dict | None = None  # summary of repo_risk.resources; never stops the run

    @property
    def ok(self) -> bool:
        """True when nothing is stopped, quarantined, unassessable or invalid."""
        return not (self.stop or self.quarantined or self.unassessable or self.invalid_checkpoints)

    def to_json(self) -> dict[str, Any]:
        """The report as a JSON object."""
        return {"ok": self.ok, **asdict(self)}


def _config_problem(path: Path, schema: str) -> str | None:
    try:
        content = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return f"{path}: file not found"
    except (OSError, ValueError, RecursionError) as error:
        return f"{path}: unreadable ({error})"
    issues = validate(content, schema).issues
    if not issues:
        return None
    # config files are the user's and the plugin's own, so naming an unknown key is safe
    details = [issue.line() if issue.keyword == "additionalProperties" else issue.brief() for issue in issues]
    return f"{path}: {'; '.join(details)}"


def check_configs(paths: ConfigPaths | None = None) -> list[str]:
    """Problems in the default config, the user's override (which may be absent) and the host tool pins."""
    paths = paths or ConfigPaths()
    problems = [
        _config_problem(paths.default, CONFIG_SCHEMA),
        _config_problem(paths.host_tools, HOST_TOOLS_SCHEMA),
    ]
    if paths.user.is_file() and (problem := _config_problem(paths.user, CONFIG_SCHEMA)):
        problems.append(f"{problem}: fix or remove it")
    return [problem for problem in problems if problem]


def _check_data_file(run: Run, path: Path, report: HandoffReport) -> None:
    original = path.read_bytes()
    try:
        content = json.loads(original.decode("utf-8"))
    except (ValueError, RecursionError) as error:
        schema = None
        validation = Validation([ValidationIssue("", "json", f"not valid JSON: {error}")], 1)
    else:
        if is_invalid_record(content):
            report.unassessable.append(path.name)
            schema = INVALID_SCHEMA
        else:
            schema = data_schema(path.name) or GENERIC_DATA_SCHEMA
        validation = validate(content, schema)
        if not validation.issues:
            return
    write_json(path, quarantine(run.data_dir, path.name, original, schema, validation))
    report.quarantined.append(path.name)
    if path.name not in report.unassessable:
        report.unassessable.append(path.name)


def check_data_files(run: Run, report: HandoffReport) -> None:
    """Replace every data file that breaks its schema (or is not JSON) with an invalid record."""
    for path in sorted(run.data_dir.glob("*.json")):
        _check_data_file(run, path, report)
        report.checked += 1


def _collected_mode(run: Run) -> str | None:
    status = run.read("collect_status.json", {}) or {}
    return None if is_invalid_record(status) else (status.get("mode") or {}).get("mode")


def check_checkpoints(run: Run, report: HandoffReport) -> None:
    """List the checkpoint findings that are missing or break the output contract. Never rewrites them."""
    deep = _collected_mode(run) == Stage.DEEP
    for checkpoint in CHECKPOINTS:
        path = run.findings / f"{checkpoint}.json"
        if not path.is_file():
            if deep or checkpoint not in DEEP_ONLY:
                report.missing_checkpoints.append(checkpoint)
            continue
        loaded = load_checkpoint(path)
        report.checked += 1
        if loaded.problem:
            briefs = [issue.brief() for issue in loaded.issues[:CHECKPOINT_ISSUES]]
            report.invalid_checkpoints[checkpoint] = briefs or ["unreadable"]


def _check_resources(run: Run, stage: Stage, config: Mapping | None) -> dict[str, Any]:
    """The resource summary; a failure of the resource checks themselves is reported, never a stop."""
    try:
        return validate_resources(run, str(stage), config=config)
    except Exception as error:  # noqa: BLE001 - resource problems never stop the run
        # type only: the message may quote a resource, and stderr reaches the orchestrator
        failure = f"resource validation failed: {type(error).__name__}"
        log(f"validate: {failure}")
        # an earlier report must not pass for this one
        with contextlib.suppress(OSError):
            run.data_path(REPORT_NAME).unlink(missing_ok=True)
        return {"report": REPORT_PATH, "error": failure}


def validate_run(
    run: Run, stage: Stage | None = None, configs: ConfigPaths | None = None, resource_config: Mapping | None = None
) -> HandoffReport:
    """Validate everything the reader at this stage will open; stage None means the collected mode."""
    report = HandoffReport(stage)
    report.problems += check_configs(configs)
    check_data_files(run, report)
    mode = _collected_mode(run)
    if stage is None:
        if mode in (Stage.LITE, Stage.DEEP):
            report.stage = Stage(mode)
        else:
            report.problems.append("no usable collect_status.json: run collect.py first")
    for name in ESSENTIAL_FILES:
        if not run.data_path(name).is_file():
            report.problems.append(f"data/{name} is missing")
        elif name in report.unassessable:
            report.problems.append(f"data/{name} failed validation")
    if stage in (Stage.LITE, Stage.DEEP) and mode and mode != stage:
        report.problems.append(f"--stage {stage} does not match the collected mode {mode}")
    if report.stage == Stage.SCORE:
        check_checkpoints(run, report)
    report.stop = bool(report.problems)
    if not report.stop:
        report.resources = _check_resources(run, report.stage, resource_config)
    return report
