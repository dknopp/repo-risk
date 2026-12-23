"""The schemas themselves: valid, resolvable, complete, and in step with the code and the fixtures."""

from __future__ import annotations

import json
import re
import tomllib
import unittest
from collections.abc import Iterator
from typing import Any

from jsonschema import Draft202012Validator

from repo_risk.checks import Check
from repo_risk.core import PLUGIN_ROOT, Status
from repo_risk.core.paths import SCHEMA_DIR
from repo_risk.core.validation import (
    INVALID_SCHEMA,
    INVALID_STATUS,
    SCHEMA_BASE_URI,
    Validation,
    ValidationIssue,
    invalid_record,
    registry,
    validate,
)
from repo_risk.tools import Severity

# resource_validation is written by repo_risk.resources (#4), not by a check
NON_CHECK_DATA_SCHEMAS = {"collect_status", "resource_validation", "scored"}
SCHEMA_FILES = sorted(SCHEMA_DIR.rglob("*.schema.json"))
CONFIG_SCHEMA = "config/config.schema.json"


def load(relative: str) -> Any:
    """Parsed JSON of a repository file."""
    return json.loads((PLUGIN_ROOT / relative).read_text(encoding="utf-8"))


def refs(node: Any) -> Iterator[str]:
    """Every $ref in a schema."""
    if isinstance(node, dict):
        if isinstance(node.get("$ref"), str):
            yield node["$ref"]
        for child in node.values():
            yield from refs(child)
    elif isinstance(node, list):
        for child in node:
            yield from refs(child)


class SchemaFileTests(unittest.TestCase):
    """Every file under schemas/ is a usable draft 2020-12 schema."""

    def test_valid_against_metaschema(self):
        """Each schema declares 2020-12, passes the metaschema and has the $id of its path."""
        self.assertTrue(SCHEMA_FILES)
        for path in SCHEMA_FILES:
            with self.subTest(path.name):
                schema = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
                Draft202012Validator.check_schema(schema)
                self.assertEqual(schema["$id"], SCHEMA_BASE_URI + path.relative_to(SCHEMA_DIR).as_posix())

    def test_every_ref_resolves(self):
        """No $ref points at a missing file or definition."""
        for path in SCHEMA_FILES:
            schema = json.loads(path.read_text(encoding="utf-8"))
            resolver = registry().resolver(base_uri=schema["$id"])
            for ref in refs(schema):
                with self.subTest(path=path.name, ref=ref):
                    resolver.lookup(ref)

    def test_every_check_has_a_payload_schema(self):
        """A registered check without schemas/data/<check>.schema.json fails here."""
        for check in Check:
            path = SCHEMA_DIR / "data" / f"{check}.schema.json"
            self.assertTrue(path.is_file(), f"{check}: no payload schema")
            self.assertIn({"$ref": "../common/results.schema.json"}, json.loads(path.read_text("utf-8"))["allOf"])
        names = {path.name.removesuffix(".schema.json") for path in (SCHEMA_DIR / "data").glob("*.schema.json")}
        self.assertLessEqual(names, {check.value for check in Check} | NON_CHECK_DATA_SCHEMAS)

    def test_enums_follow_the_code(self):
        """The status and severity enums are the code's."""
        statuses = load("schemas/common/status.schema.json")["enum"]
        self.assertEqual(set(statuses), {status.value for status in Status})
        severities = load("schemas/common/finding.schema.json")["properties"]["severity"]["enum"]
        self.assertEqual(set(severities), {severity.value for severity in Severity})
        self.assertEqual(Status.INVALID, INVALID_STATUS)


class FixtureTests(unittest.TestCase):
    """Real files validate, and broken samples do not."""

    def assert_valid(self, instance: Any, schema: str) -> None:
        """Fail with the issues when the instance breaks the schema."""
        self.assertEqual([issue.line() for issue in validate(instance, schema).issues], [])

    def test_config_files(self):
        """The shipped config files and a partial user override validate."""
        self.assert_valid(load("config/default-config.json"), CONFIG_SCHEMA)
        self.assert_valid(load("config/host-tools.json"), "config/host-tools.schema.json")
        self.assert_valid({"_note": "x", "history": {"days": 30}}, CONFIG_SCHEMA)
        self.assert_valid({"osv_scanner_timeout_seconds": 60, "deep": {"max_attestation_files": 3}}, CONFIG_SCHEMA)

    def test_broken_config(self):
        """Wrong values, unknown keys and a short hash are refused."""
        for sample in ({"mode": "Deep"}, {"workdirr": "x"}, {"deep": {"tools": {"syft": "maybe"}}}):
            with self.subTest(sample=sample):
                self.assertTrue(validate(sample, CONFIG_SCHEMA).issues)
        pins = load("config/host-tools.json")
        pins["tools"]["osv-scanner"]["platforms"]["linux-amd64"]["sha256"] = "a" * 63
        self.assertTrue(validate(pins, "config/host-tools.schema.json").issues)

    def test_example_scored_report(self):
        """The example scored.json validates."""
        self.assert_valid(load("examples/chalk-chalk-2026-12-04.json"), "data/scored.schema.json")

    def test_contract_example(self):
        """The example in the output contract agrees with the checkpoint schema."""
        contract = (PLUGIN_ROOT / "skills/repo-risk/references/finding-schema.md").read_text(encoding="utf-8")
        example = json.loads(re.search(r"```json\n(.*?)\n```", contract, re.S).group(1))
        self.assert_valid(example, "findings/checkpoint.schema.json")

    def test_invalid_record(self):
        """The record that replaces an invalid output has its own valid shape."""
        validation = Validation([ValidationIssue("/a", "type", "wrong")], 1)
        self.assert_valid(invalid_record("data/x.json", None, validation, None), INVALID_SCHEMA)


class LockTests(unittest.TestCase):
    """jsonschema and its dependencies are pinned and installable from wheels everywhere."""

    def test_pinned_and_locked(self):
        """Exact pins, a wheel for every package, and rpds-py wheels for all six platforms."""
        project = tomllib.loads((PLUGIN_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        lock = tomllib.loads((PLUGIN_ROOT / "uv.lock").read_text(encoding="utf-8"))
        packages = {package["name"]: package for package in lock["package"]}
        for name in ("jsonschema", "referencing"):
            self.assertIn(f"{name}=={packages[name]['version']}", project["project"]["dependencies"])
        for package in packages.values():
            if "registry" in package["source"]:
                self.assertTrue(package.get("wheels"), package["name"])
        wheels = " ".join(wheel["url"].rsplit("/", 1)[-1] for wheel in packages["rpds-py"]["wheels"])
        for platform in (
            r"win_amd64",
            r"win_arm64",
            r"macosx_\w+_x86_64",
            r"macosx_\w+_arm64",
            r"manylinux\w+_x86_64",
            r"manylinux\w+_aarch64",
        ):
            self.assertRegex(wheels, rf"cp312-cp312-{platform}")


if __name__ == "__main__":
    unittest.main()
