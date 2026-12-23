"""JSON Schema validation of repo-risk's own JSON, and the record that replaces an invalid output.

The schemas live in schemas/ (draft 2020-12). data/<name>.json is checked against
schemas/data/<name>.schema.json, found by file name, so core needs no knowledge of the checks.

Error messages quote instance values, which may be attacker text. They go only into data files; anything
printed for the orchestrator uses ValidationIssue.brief().
"""

from __future__ import annotations

import functools
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from repo_risk.core.logs import log
from repo_risk.core.paths import SCHEMA_DIR

SCHEMA_BASE_URI = "https://schemas.repo-risk.invalid/"
INVALID_STATUS = "invalid"
GENERIC_DATA_SCHEMA = "common/data-file.schema.json"
INVALID_SCHEMA = "common/invalid.schema.json"
RESULTS_SCHEMA = "common/results.schema.json"
MAX_REPORTED_ERRORS = 20
MAX_MESSAGE = 300
ARRAY_INDEX = re.compile(r"[0-9]+")


@dataclass(frozen=True)
class ValidationIssue:
    """One way a document breaks its schema."""

    path: str  # JSON pointer into the document; "" is the root
    keyword: str
    message: str  # quotes the document: untrusted text
    expected: str | None = None  # taken from the schema only

    def line(self) -> str:
        """The full message, for data files (agents already treat those as untrusted)."""
        return f"{self.path or '/'}: {self.message}"

    def brief(self) -> str:
        """The failure without any text from the document, safe to print for the orchestrator.

        A pointer segment is kept only if it is an array index or a property name a schema declares: any other
        key was chosen by whoever wrote the document.
        """
        declared = declared_names()
        segments = [
            segment if ARRAY_INDEX.fullmatch(segment) or segment in declared else "*"
            for segment in self.path.split("/")[1:]
        ]
        detail = f" ({self.expected})" if self.expected else ""
        return f"/{'/'.join(segments)}: {self.keyword}{detail}"


@dataclass(frozen=True)
class Validation:
    """The first MAX_REPORTED_ERRORS issues of a document, and how many there were in all."""

    issues: list[ValidationIssue]
    error_count: int


@functools.cache
def _schemas() -> dict[str, dict]:
    documents = (json.loads(path.read_text(encoding="utf-8")) for path in sorted(SCHEMA_DIR.rglob("*.schema.json")))
    return {document["$id"]: document for document in documents}


@functools.cache
def registry() -> Registry:
    """Every schema under schemas/, keyed by its $id. Nothing is ever retrieved from elsewhere."""
    return Registry().with_resources(
        (uri, Resource.from_contents(document, default_specification=DRAFT202012))
        for uri, document in _schemas().items()
    )


def _property_names(node: Any) -> Iterator[str]:
    if isinstance(node, dict):
        if isinstance(node.get("properties"), dict):
            yield from node["properties"]
        for child in node.values():
            yield from _property_names(child)
    elif isinstance(node, list):
        for child in node:
            yield from _property_names(child)


@functools.cache
def declared_names() -> frozenset[str]:
    """Every property name any schema declares."""
    return frozenset(_property_names(list(_schemas().values())))


def schema_uri(name: str) -> str:
    """The $id of the schema at schemas/<name>."""
    return SCHEMA_BASE_URI + name


@functools.cache
def _validator(name: str) -> Draft202012Validator:
    return Draft202012Validator({"$ref": schema_uri(name)}, registry=registry())


def to_plain(content: Any) -> Any:
    """Content as it will read back once written: the exact form write_json produces."""
    return json.loads(json.dumps(content, ensure_ascii=False, default=str))


def _expected(error: ValidationError) -> str | None:
    value = error.validator_value
    if error.validator == "required":
        return "missing " + ", ".join(name for name in value if name not in error.instance)
    if error.validator in ("enum", "const"):
        return "allowed: " + ", ".join(json.dumps(item) for item in (value if error.validator == "enum" else [value]))
    if error.validator == "type":
        return "expected " + " or ".join([value] if isinstance(value, str) else value)
    return None


def _issue(error: ValidationError) -> ValidationIssue:
    pointer = "".join("/" + str(part).replace("~", "~0").replace("/", "~1") for part in error.absolute_path)
    return ValidationIssue(pointer, str(error.validator), error.message[:MAX_MESSAGE], _expected(error))


def validate(instance: Any, schema: str) -> Validation:
    """Check an instance against schemas/<schema>."""
    issues = [_issue(error) for error in _validator(schema).iter_errors(instance)]
    # a `required` keyword yields one error per missing property, all with the same schema-side detail
    unique = sorted(dict.fromkeys(issues), key=lambda issue: (issue.path, issue.keyword, issue.message))
    return Validation(unique[:MAX_REPORTED_ERRORS], len(unique))


def data_schema(name: str) -> str | None:
    """The schema of data/<name>, or None when it has none of its own."""
    if Path(name).name != name:
        return None
    schema = f"data/{Path(name).stem}.schema.json"
    return schema if (SCHEMA_DIR / schema).is_file() else None


def is_invalid_record(content: Any) -> bool:
    """True when content is the record that replaced an invalid output."""
    return (
        isinstance(content, dict)
        and content.get("status") == INVALID_STATUS
        and isinstance(content.get("validation"), dict)
    )


def invalid_record(file: str, schema: str | None, validation: Validation, original: str | None) -> dict:
    """The unassessable record written instead of a document that failed validation."""
    return {
        "check": Path(file).stem,
        "status": INVALID_STATUS,
        "reason": f"{file} did not match {schema or 'JSON'}; everything it covers is unassessable",
        "errors": [issue.line() for issue in validation.issues],
        "validation": {"file": file, "schema": schema, "error_count": validation.error_count, "original": original},
    }


def quarantine(data_dir: Path, name: str, original: bytes, schema: str | None, validation: Validation) -> dict:
    """Keep the original in data/invalid/<name> and return the record to write in its place."""
    kept = data_dir / "invalid" / name
    kept.parent.mkdir(parents=True, exist_ok=True)
    kept.write_bytes(original)
    log(f"{name}: failed schema validation ({validation.error_count} errors); written as unassessable")
    return invalid_record(f"data/{name}", schema, validation, f"data/invalid/{name}")


def checked_for_write(data_dir: Path, name: str, content: Any, schema: str | None = None) -> Any:
    """Content if it may be written to data/<name>, else the invalid record that replaces it.

    A file with no schema of its own is returned unchecked.
    """
    schema = schema or data_schema(name)
    if schema is None:
        return content
    plain = to_plain(content)
    validation = validate(plain, INVALID_SCHEMA if is_invalid_record(plain) else schema)
    if not validation.issues:
        return content
    original = json.dumps(content, indent=2, ensure_ascii=False, default=str).encode("utf-8", "backslashreplace")
    return quarantine(data_dir, name, original, schema, validation)


def unassessable_data_files(data_dir: Path) -> list[str]:
    """Names of the top-level data files that are invalid records or cannot be parsed."""
    names = []
    for path in sorted(data_dir.glob("*.json")):
        try:
            content = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            names.append(path.name)
            continue
        if is_invalid_record(content):
            names.append(path.name)
    return names
