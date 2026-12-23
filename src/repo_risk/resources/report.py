"""Check a run's resources for one stage and write data/resource_validation.json."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from repo_risk.core.logs import log
from repo_risk.core.run import Run
from repo_risk.core.timestamps import now_iso
from repo_risk.core.validation import is_invalid_record
from repo_risk.resources.constants import (
    REPORT_NAME,
    REPORT_PATH,
    REPORT_SCHEMA_VERSION,
    ResourceKind,
    ResourceStatus,
)
from repo_risk.resources.context import ValidationContext
from repo_risk.resources.registry import RESOURCES, ResourceSpec, files_for
from repo_risk.resources.text import ascii_safe
from repo_risk.resources.validators import VALIDATORS, FileResult
from repo_risk.resources.vendored import VENDOR_DIR, schema_provenance

# a resource takes the first of these that any of its files has
WORST_FIRST = (ResourceStatus.INVALID, ResourceStatus.UNAVAILABLE, ResourceStatus.FLAGGED, ResourceStatus.OK)


def _run_validator(spec: ResourceSpec, path: Path, rel: str, context: ValidationContext) -> FileResult:
    try:
        return VALIDATORS[spec.kind](path, rel, context.caps[spec.cap], context)
    except RecursionError:
        return FileResult(ascii_safe(rel)).add_errors(["nesting too deep"])
    except MemoryError:
        return FileResult(ascii_safe(rel)).add_errors(["too large to parse in memory"])
    except Exception as error:  # noqa: BLE001 - a broken validator is "unavailable", never ok
        # the message may quote the resource, and stderr reaches the orchestrator: name the type only
        log(f"resources: {spec.key}: validator error: {type(error).__name__}")
        return FileResult(ascii_safe(rel)).unavailable(f"validator error: {type(error).__name__}")


def _entry(spec: ResourceSpec, context: ValidationContext) -> dict[str, Any]:
    provenance = schema_provenance(spec.schema, context.vendor_dir) if spec.schema else None
    entry = {
        "key": spec.key,
        "pattern": spec.pattern,
        "kind": str(spec.kind),
        "validator": spec.validator,
        "schema": provenance,
        "readers": sorted(spec.readers),
    }
    if spec.kind in (ResourceKind.EXEMPT, ResourceKind.ON_WRITE):
        return {**entry, "status": str(ResourceStatus.EXEMPT), "reason": spec.reason}
    results = [
        _run_validator(spec, path, path.relative_to(context.run_root).as_posix(), context)
        for path in files_for(spec, context.run_root)
    ]
    statuses = {result.status for result in results}
    status = next((status for status in WORST_FIRST if status in statuses), ResourceStatus.ABSENT)
    if spec.schema and provenance is None:
        status = ResourceStatus.UNAVAILABLE
    return {**entry, "status": str(status), "files": [result.to_json() for result in results]}


def _summary(entries: list[dict], *, report_valid: bool) -> dict[str, Any]:
    """Counts, resource keys and agent names only: the orchestrator reads this."""
    files = [item for entry in entries for item in entry.get("files", [])]
    counted = (ResourceStatus.OK, ResourceStatus.FLAGGED, ResourceStatus.INVALID, ResourceStatus.UNAVAILABLE)
    invalid = []
    unavailable = []
    for entry in entries:
        statuses = [item["status"] for item in entry.get("files", [])]
        if count := statuses.count(ResourceStatus.INVALID):
            invalid.append({"key": entry["key"], "files": count, "readers": entry["readers"]})
        if ResourceStatus.UNAVAILABLE in statuses or entry["status"] == ResourceStatus.UNAVAILABLE:
            unavailable.append(entry["key"])
    return {
        "report": REPORT_PATH,
        "report_valid": report_valid,
        "checked_files": len(files),
        **{str(status): sum(item["status"] == status for item in files) for status in counted},
        "invalid_resources": invalid,
        "unavailable_resources": unavailable,
    }


def _previous_stages(run: Run) -> dict:
    try:
        existing = run.read(REPORT_NAME, None)
    except (OSError, ValueError, RecursionError):
        return {}
    if is_invalid_record(existing) or not isinstance(existing, dict) or not isinstance(existing.get("stages"), dict):
        return {}
    return existing["stages"]


def validate_resources(
    run: Run, stage: str, *, vendor_dir: Path = VENDOR_DIR, config: Mapping | None = None
) -> dict[str, Any]:
    """Check the resources read at this stage, record them in the report and return a content-free summary."""
    context = ValidationContext.build(run.root, stage, vendor_dir=vendor_dir, config=config)
    entries = [_entry(spec, context) for spec in RESOURCES if stage in spec.stages and spec.kind != ResourceKind.REPORT]
    stages = _previous_stages(run) | {stage: {"generated": now_iso(), "resources": entries}}
    run.write(REPORT_NAME, {"schema_version": REPORT_SCHEMA_VERSION, "stages": stages})
    report_valid = not is_invalid_record(run.read(REPORT_NAME))
    if not report_valid:
        log("resources: the report failed its own schema")
    return _summary(entries, report_valid=report_valid)
