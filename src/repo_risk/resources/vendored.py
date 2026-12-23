"""The third-party schemas under vendor/schemas/, checked against their recorded SHA-256 before use."""

from __future__ import annotations

import functools
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from repo_risk.core.paths import PLUGIN_ROOT

VENDOR_DIR = PLUGIN_ROOT / "vendor" / "schemas"


class VendoredSchemaError(Exception):
    """A vendored schema is missing, changed or unusable."""


@dataclass(frozen=True)
class VendoredSchema:
    """One entry of vendor/schemas/manifest.json."""

    name: str
    version: str
    license: str
    root: str
    files: tuple[dict, ...]
    spec_versions: tuple[str, ...]


def load_manifest(vendor_dir: Path = VENDOR_DIR) -> dict[str, VendoredSchema]:
    """The manifest's schemas by name."""
    try:
        manifest = json.loads((vendor_dir / "manifest.json").read_text(encoding="utf-8"))
        return {
            entry["name"]: VendoredSchema(
                entry["name"],
                entry["version"],
                entry["license"],
                entry["root"],
                tuple(entry["files"]),
                tuple(entry["spec_versions"]),
            )
            for entry in manifest["schemas"]
        }
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise VendoredSchemaError(f"unusable manifest ({type(error).__name__})") from error


def _entry(name: str, vendor_dir: Path) -> VendoredSchema:
    entry = load_manifest(vendor_dir).get(name)
    if entry is None:
        raise VendoredSchemaError(f"{name} is not in the manifest")
    return entry


def verified_documents(entry: VendoredSchema, vendor_dir: Path) -> dict[str, dict]:
    """The entry's parsed JSON files by path, after checking every file's SHA-256."""
    documents = {}
    for item in entry.files:
        try:
            content = (vendor_dir / item["path"]).read_bytes()
        except OSError as error:
            raise VendoredSchemaError(f"{item['path']} is missing") from error
        if hashlib.sha256(content).hexdigest() != item["sha256"]:
            raise VendoredSchemaError(f"{item['path']} does not match its recorded SHA-256")
        if item["path"].endswith(".json"):
            documents[item["path"]] = json.loads(content)
    return documents


@functools.cache
def build_validator(name: str, vendor_dir: Path = VENDOR_DIR) -> Any:
    """A jsonschema validator for a vendored schema; references resolve only within its own files."""
    try:
        from jsonschema.validators import validator_for  # noqa: PLC0415 - a missing library is "unavailable"
        from referencing import Registry, Resource  # noqa: PLC0415
    except ImportError as error:
        raise VendoredSchemaError("jsonschema not installed") from error
    entry = _entry(name, vendor_dir)
    documents = verified_documents(entry, vendor_dir)
    root = documents[entry.root]
    registry = Registry().with_resources(
        [(document["$id"], Resource.from_contents(document)) for document in documents.values()]
    )
    cls = validator_for(root)
    cls.check_schema(root)
    return cls(root, registry=registry)


def schema_provenance(name: str, vendor_dir: Path = VENDOR_DIR) -> dict | None:
    """Name, version, source and root hash of a vendored schema; None when the manifest cannot say."""
    try:
        entry = _entry(name, vendor_dir)
        root = next(item for item in entry.files if item["path"] == entry.root)
        return {"name": name, "version": entry.version, "source": root["source"], "sha256": root["sha256"]}
    except (VendoredSchemaError, StopIteration, KeyError):
        return None
