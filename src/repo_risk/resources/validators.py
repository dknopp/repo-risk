"""One validator per resource kind. They only read: the scorer re-reads cited files."""

from __future__ import annotations

import tomllib
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from fnmatch import fnmatchcase
from itertools import islice
from pathlib import Path
from typing import Any

from repo_risk.resources.constants import MAX_ERRORS, MAX_FLAGS, FlagKind, ResourceKind, ResourceStatus
from repo_risk.resources.context import ValidationContext
from repo_risk.resources.text import ascii_safe, decode_strict, json_string_flags, strict_json_loads, text_flags
from repo_risk.resources.vendored import VendoredSchemaError, build_validator, load_manifest

TRUNCATABLE = "data/deep_raw/*.out"
TRUNCATED_NOTE = "truncated multibyte sequence at cap"


@dataclass
class FileResult:
    """The outcome for one file."""

    path: str
    status: ResourceStatus = ResourceStatus.OK
    bytes: int = 0
    errors: list[str] = field(default_factory=list)
    flags: list[dict] = field(default_factory=list)
    flags_total: int = 0
    records_checked: int = 0

    def add_errors(self, messages: list[str]) -> FileResult:
        """Record errors (the file is then invalid); only the first MAX_ERRORS are kept."""
        self.errors = [ascii_safe(message) for message in messages[:MAX_ERRORS]]
        if len(messages) > MAX_ERRORS:
            self.errors.append("... more errors omitted")
        return self.settle()

    def add_flags(self, found: tuple[list[dict], int]) -> FileResult:
        """Record flagged characters."""
        self.flags, self.flags_total = found
        return self.settle()

    def settle(self) -> FileResult:
        """Set the status from the errors and flags."""
        if self.errors:
            self.status = ResourceStatus.INVALID
        elif self.flags_total:
            self.status = ResourceStatus.FLAGGED
        return self

    def unavailable(self, reason: str) -> FileResult:
        """Mark the file as not validated."""
        self.status = ResourceStatus.UNAVAILABLE
        self.errors = [ascii_safe(reason)]
        return self

    def to_json(self) -> dict[str, Any]:
        """The result as written to the report."""
        return asdict(self)


Validator = Callable[[Path, str, int, ValidationContext], FileResult]


def _read_capped(path: Path, rel: str, cap: int) -> tuple[FileResult, bytes | None]:
    result = FileResult(ascii_safe(rel))
    if path.is_symlink():
        return result.add_errors(["symbolic link not followed"]), None
    result.bytes = path.stat().st_size
    if result.bytes > cap:
        return result.add_errors([f"too large: {result.bytes} bytes > cap {cap}"]), None
    return result, path.read_bytes()


def _read_text(path: Path, rel: str, cap: int) -> tuple[FileResult, str | None]:
    result, raw = _read_capped(path, rel, cap)
    if raw is None:
        return result, None
    text, error, _ = decode_strict(raw)
    if error:
        result.add_errors([error])
    return result, text


def _read_json(path: Path, rel: str, cap: int) -> tuple[FileResult, Any]:
    """The result so far and the parsed document; the document is meaningless once the result is invalid."""
    result, text = _read_text(path, rel, cap)
    if text is None:
        return result, None
    try:
        content = strict_json_loads(text)
    except ValueError as error:
        return result.add_errors([f"not valid JSON: {error}"]), None
    result.add_flags(json_string_flags(content))
    return result, content


def validate_text(path: Path, rel: str, cap: int, context: ValidationContext) -> FileResult:
    """Size cap, strict UTF-8 and character flags."""
    result, raw = _read_capped(path, rel, cap)
    if raw is None:
        return result
    cut_by_producer = fnmatchcase(rel, TRUNCATABLE) and len(raw) == cap
    text, error, truncated = decode_strict(raw, allow_truncated_tail=cut_by_producer)
    if error:
        return result.add_errors([error])
    flags, total = text_flags(text)
    if truncated:
        last_line = text.split("\n")
        tail = {
            "line": len(last_line),
            "column": len(last_line[-1]) + 1,
            "codepoint": "U+FFFD",
            "kind": str(FlagKind.REPLACEMENT_CHARACTER),
            "note": TRUNCATED_NOTE,
        }
        flags, total = [*flags[: MAX_FLAGS - 1], tail], total + 1
    return result.add_flags((flags, total))


def validate_tool_json(path: Path, rel: str, cap: int, context: ValidationContext) -> FileResult:
    """Strict UTF-8 and JSON, with character flags on every string."""
    result, _ = _read_json(path, rel, cap)
    return result


def _as_list(content: Any, key: str, pointer: str) -> list:
    """content[key] as a list, [] when absent; content must be an object."""
    if not isinstance(content, dict):
        raise ValueError(pointer or "/")
    value = content.get(key, [])
    if not isinstance(value, list):
        raise ValueError(f"{pointer}/{key}")
    return value


def _osv_records(content: Any) -> list[tuple[str, Any]]:
    """(pointer, record) for every vulnerability; ValueError with the pointer where the shape is wrong."""
    if not isinstance(content, dict) or "results" not in content:
        raise ValueError("/results")
    records = []
    for result_index, result in enumerate(_as_list(content, "results", "")):
        for package_index, package in enumerate(_as_list(result, "packages", f"/results/{result_index}")):
            pointer = f"/results/{result_index}/packages/{package_index}"
            for vuln_index, record in enumerate(_as_list(package, "vulnerabilities", pointer)):
                records.append((f"{pointer}/vulnerabilities/{vuln_index}", record))
    return records


def _schema_errors(validator: Any, instance: Any, pointer: str) -> list[str]:
    errors = islice(validator.iter_errors(instance), MAX_ERRORS + 1)
    return [f"{pointer}{''.join(f'/{part}' for part in error.absolute_path)}: {error.message}" for error in errors]


def validate_osv_scanner(path: Path, rel: str, cap: int, context: ValidationContext) -> FileResult:
    """An osv-scanner report: every vulnerability record against the OSV schema."""
    result, content = _read_json(path, rel, cap)
    if result.status == ResourceStatus.INVALID:
        return result
    try:
        records = _osv_records(content)
    except ValueError as error:
        return result.add_errors([f"unexpected osv-scanner report shape at {error}"])
    try:
        validator = build_validator("osv", context.vendor_dir)
    except VendoredSchemaError as error:
        return result.unavailable(str(error))
    errors: list[str] = []
    for pointer, record in records:
        result.records_checked += 1
        if len(errors) <= MAX_ERRORS:
            errors += _schema_errors(validator, record, pointer)
    return result.add_errors(errors)


def validate_cyclonedx(path: Path, rel: str, cap: int, context: ValidationContext) -> FileResult:
    """A CycloneDX SBOM of a vendored spec version."""
    result, content = _read_json(path, rel, cap)
    if result.status == ResourceStatus.INVALID:
        return result
    try:
        versions = load_manifest(context.vendor_dir)["cyclonedx"].spec_versions
        validator = build_validator("cyclonedx", context.vendor_dir)
    except (VendoredSchemaError, KeyError) as error:
        return result.unavailable(str(error))
    version = content.get("specVersion") if isinstance(content, dict) else None
    if version not in versions:
        vendored = ", ".join(versions)
        return result.add_errors([f"unsupported CycloneDX specVersion '{version}' (vendored: {vendored})"])
    result.records_checked = 1
    return result.add_errors(_schema_errors(validator, content, ""))


def validate_lockfile(path: Path, rel: str, cap: int, context: ValidationContext) -> FileResult:
    """Text checks, then a JSON or TOML parse where the name says which; there are no lockfile schemas."""
    result, text = _read_text(path, rel, cap)
    if text is None:
        return result
    result.add_flags(text_flags(text))
    try:
        if path.suffix == ".json":
            strict_json_loads(text)
        elif path.name == "Cargo.lock":
            tomllib.loads(text)
    except ValueError as error:
        return result.add_errors([f"does not parse: {error}"])
    return result


VALIDATORS: dict[ResourceKind, Validator] = {
    ResourceKind.TEXT: validate_text,
    ResourceKind.TOOL_JSON: validate_tool_json,
    ResourceKind.REPO_JSON: validate_tool_json,
    ResourceKind.OSV_SCANNER: validate_osv_scanner,
    ResourceKind.CYCLONEDX: validate_cyclonedx,
    ResourceKind.LOCKFILE: validate_lockfile,
}
