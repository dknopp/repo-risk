"""repo_risk.resources: one valid and one invalid sample per resource type, the registry and the report.

The real-tool fixtures in tests/fixtures/resources/ were made from a directory holding PWN_REQUEST_WORKFLOW
(tests/test_core.py), a package.json and a package-lock.json pinning lodash 4.17.15:

- osv-scanner-2.7.1-lodash.json: osv-scanner 2.7.1 (scripts/host_tools.py install), as written to
  data/scanner_raw/osv-scanner-source.json by `scripts/dependencies <run_dir>`;
- syft-1.57.2.cdx.json: Syft 1.57.2 release binary, checked against its checksums file, with
  `syft scan dir:<copy of src> --source-name fixture -o cyclonedx-json`.
"""

from __future__ import annotations

import json
import re
import shutil
import tempfile
import unittest
import urllib.request
from fnmatch import fnmatchcase
from pathlib import Path
from unittest import mock

from repo_risk.core import PLUGIN_ROOT, Run
from repo_risk.core.paths import SCHEMA_DIR
from repo_risk.core.validation import is_invalid_record, validate
from repo_risk.resources import RESOURCES, ValidationContext, spec_for, validate_resources
from repo_risk.resources.constants import MAX_FLAGS, ResourceKind
from repo_risk.resources.validators import VALIDATORS
from repo_risk.resources.vendored import VENDOR_DIR, build_validator, load_manifest, verified_documents

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "resources"
CONFIG = {"history": {"max_diff_kb": 1}}
REPORT_SCHEMA = "data/resource_validation.schema.json"
TARGET_FILE_NAMES = {"package.json"}
RUN_DIRS = ("data/", "src/", "artifacts/", "deep/", "resolve/", "resolved/", "findings/")
OSV_RECORD = {"id": "GHSA-aaaa-bbbb-cccc", "modified": "2026-01-01T00:00:00Z"}
BOM = {"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [{"type": "library", "name": "left-pad"}]}
CHECKPOINT = {"checkpoint": "code_malware", "findings": []}


def osv_report(record: dict) -> str:
    """An osv-scanner report with one vulnerability record."""
    return json.dumps({"results": [{"packages": [{"vulnerabilities": [record]}]}]})


class ResourceTestCase(unittest.TestCase):
    """A run directory to drop samples into."""

    def setUp(self):
        """Create the run; forget validators built by other tests."""
        build_validator.cache_clear()
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.addCleanup(build_validator.cache_clear)
        self.scratch = Path(temp_dir.name)
        self.run_dir = Run.create(self.scratch / "run")

    def put(self, rel: str, content: str | bytes) -> Path:
        """Write a sample into the run."""
        path = self.run_dir.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode("utf-8") if isinstance(content, str) else content)
        return path

    def context(self, stage: str = "lite", **changes: object) -> ValidationContext:
        """A context that reads no user config."""
        return ValidationContext.build(self.run_dir.root, stage, config=CONFIG, **changes)

    def check(self, rel: str, content: str | bytes | None = None, **changes: object) -> dict:
        """The result for one file, through the registry entry its path selects."""
        if content is not None:
            self.put(rel, content)
        spec = spec_for(rel)
        context = self.context(**changes)
        return VALIDATORS[spec.kind](self.run_dir.root / rel, rel, context.caps[spec.cap], context).to_json()

    def assert_status(self, status: str, rel: str, content: str | bytes, text: str = "") -> dict:
        """The file gets this status, with text in its errors."""
        result = self.check(rel, content)
        self.assertEqual(result["status"], status, result)
        self.assertIn(text, " ".join(result["errors"]))
        return result


class TextTests(ResourceTestCase):
    """Diffs, raw scanner text, sandbox output and quarantined originals."""

    def test_commit_diff(self):
        """Encoding, size and hidden characters; CRLF is ordinary."""
        rel = "data/diffs/abc.patch"
        self.assert_status("ok", rel, "+x = 1\r\n+y = 2\r\n")
        self.assert_status("invalid", rel, b"+\xff\xfe", "not valid UTF-8 at byte 1")
        self.assert_status("invalid", rel, b"a" * (4 * 1024 + 1025), "too large")
        flags = self.assert_status("flagged", rel, "ok\n+x = 1 \u202e")["flags"]
        self.assertEqual(flags, [{"line": 2, "column": 8, "codepoint": "U+202E", "kind": "bidi_control"}])
        for char, kind in (
            ("\ufffd", "replacement_character"),
            ("\u3164", "invisible_format"),
            ("\u200b", "invisible_format"),
            ("\x1b", "control"),
            ("\u2028", "line_separator"),
            ("\U000e0100", "variation_selector"),
        ):
            with self.subTest(kind=kind, code=ord(char)):
                self.assertEqual(self.assert_status("flagged", rel, f"a{char}b")["flags"][0]["kind"], kind)

    def test_scanner_and_quarantined_files(self):
        """Valid UTF-8 passes, anything else is invalid; quarantined JSON need not parse."""
        for rel in ("data/scanner_raw/secrets.out", "data/deep_raw/capa.out", "data/invalid/licenses.json"):
            with self.subTest(rel):
                self.assert_status("ok", rel, "not json{\n")
                self.assert_status("invalid", rel, b"bad \xff byte\n", "not valid UTF-8")
        self.assertEqual(spec_for("data/invalid/x.json").key, "quarantined_original")
        self.assert_status("ok", "data/scanner_raw/secrets.json", "[]")
        self.assert_status("invalid", "data/scanner_raw/secrets.json", b"[\xff]", "not valid UTF-8")

    def test_truncated_tail(self):
        """A multibyte sequence cut at the producer's byte cap is flagged, not invalid."""
        content = b"abc\n" + "\u202e".encode() * MAX_FLAGS + "\u00e9".encode()[:1]
        context = self.context("deep")
        caps = {**context.caps, "deep_raw": len(content)}
        path = self.put("data/deep_raw/capa.out", content)
        result = VALIDATORS[ResourceKind.TEXT](path, "data/deep_raw/capa.out", caps["deep_raw"], context)
        self.assertEqual(result.status, "flagged")
        self.assertEqual(result.flags[-1]["note"], "truncated multibyte sequence at cap")
        self.assertEqual((len(result.flags), result.flags_total), (MAX_FLAGS, MAX_FLAGS + 1))
        self.assert_status("invalid", "data/deep_raw/capa.out", content, "not valid UTF-8")

    def test_symlink(self):
        """A link is never followed."""
        target = self.put("elsewhere.txt", "x")
        link = self.run_dir.root / "resolved" / "link.txt"
        link.parent.mkdir()
        try:
            link.symlink_to(target)
        except OSError:
            self.skipTest("symbolic links are not permitted here")
        result = self.check("resolved/link.txt")
        self.assertEqual((result["status"], result["errors"]), ("invalid", ["symbolic link not followed"]))


class JsonTests(ResourceTestCase):
    """Tool JSON, repo-risk's JSON, osv-scanner reports, SBOMs and lockfiles."""

    def test_zizmor_report(self):
        """Strict JSON."""
        rel = "data/scanner_raw/zizmor.json"
        self.assert_status("ok", rel, '[{"ident":"unpinned-uses"}]')
        for content in ('[{"ident":', "[NaN]", '{"a":1,"a":2}'):
            with self.subTest(content):
                self.assert_status("invalid", rel, content, "not valid JSON")

    def test_repo_json_strings(self):
        """Hidden characters in keys and values are located by JSON pointer."""
        rel = "data/intel.json"
        self.assert_status("ok", rel, '{"k": "a"}')
        flags = self.assert_status("flagged", rel, '{"k": "a\\u2066b"}')["flags"]
        self.assertEqual((flags[0]["pointer"], flags[0]["key"], flags[0]["offset"]), ("/k", False, 1))
        flags = self.assert_status("flagged", rel, '{"a/\\u200b": 1}')["flags"]
        self.assertEqual((flags[0]["pointer"], flags[0]["key"]), ("/a~1\\u200b", True))
        self.assert_status("invalid", rel, b'{"k": "\xff"}', "not valid UTF-8")

    def test_osv_scanner_report(self):
        """Every record is checked against the OSV schema."""
        rel = "data/scanner_raw/osv-scanner-source.json"
        self.assertEqual(self.assert_status("ok", rel, osv_report(OSV_RECORD))["records_checked"], 1)
        errors = self.assert_status("invalid", rel, osv_report({"id": "NOPE-1"}))["errors"]
        self.assertTrue(errors[0].startswith("/results/0/packages/0/vulnerabilities/0"), errors)
        self.assert_status("invalid", rel, '{"results": "x"}', "unexpected osv-scanner report shape at /results")
        self.assert_status("invalid", rel, "", "not valid JSON")

    def test_real_osv_scanner_output(self):
        """osv-scanner 2.7.1's own report validates."""
        result = self.check(
            "data/scanner_raw/osv-scanner-source.json", (FIXTURES / "osv-scanner-2.7.1-lodash.json").read_bytes()
        )
        self.assertIn(result["status"], ("ok", "flagged"), result["errors"])
        self.assertGreaterEqual(result["records_checked"], 1)

    def test_cyclonedx_sbom(self):
        """CycloneDX 1.7 only, against its schema."""
        rel = "deep/sbom/source.cdx.json"
        self.assert_status("ok", rel, json.dumps(BOM))
        self.assert_status("invalid", rel, json.dumps(BOM | {"components": [{"type": "nope", "name": "x"}]}))
        self.assert_status("invalid", rel, json.dumps(BOM | {"specVersion": "1.5"}), "unsupported")

    def test_real_syft_output(self):
        """Syft 1.57.2's own SBOM validates."""
        result = self.check("deep/sbom/source.cdx.json", (FIXTURES / "syft-1.57.2.cdx.json").read_bytes())
        self.assertIn(result["status"], ("ok", "flagged"), result["errors"])

    def test_resolved_lockfiles(self):
        """Lockfiles parse as their format says."""
        self.assert_status("ok", "resolved/npm/a/package-lock.json", '{"lockfileVersion": 3}')
        self.assert_status("ok", "resolved/cargo/a/Cargo.lock", 'version = 4\n[[package]]\nname = "a"\n')
        self.assert_status("ok", "resolved/pypi/a/requirements.resolved.txt", "six==1.17.0\n")
        self.assert_status("invalid", "resolved/npm/a/package-lock.json", "{", "does not parse")
        self.assert_status("invalid", "resolved/cargo/a/Cargo.lock", "[[package", "does not parse")
        self.assert_status("invalid", "resolved/pypi/a/requirements.resolved.txt", b"\xff", "not valid UTF-8")


class VendoredSchemaTests(ResourceTestCase):
    """The vendored schemas are the pinned ones, and used offline."""

    def test_hashes_and_metaschemas(self):
        """Every file matches its recorded SHA-256 and each root is a valid schema."""
        for name, entry in load_manifest().items():
            with self.subTest(name):
                self.assertTrue(verified_documents(entry, VENDOR_DIR))
                build_validator(name)

    def test_changed_schema_is_unavailable(self):
        """A schema that no longer matches its hash is never used, records or not."""
        copy = self.scratch / "schemas"
        shutil.copytree(VENDOR_DIR, copy)
        with (copy / "osv" / "v1.9.3" / "schema.json").open("ab") as schema:
            schema.write(b" ")
        rel = "data/scanner_raw/osv-scanner-source.json"
        for content in (osv_report(OSV_RECORD), '{"results": []}'):
            self.assertEqual(self.check(rel, content, vendor_dir=copy)["status"], "unavailable")

    def test_no_network(self):
        """References resolve from the vendored files alone."""
        with mock.patch.object(urllib.request, "urlopen", side_effect=AssertionError("network")):
            self.assert_status("ok", "deep/sbom/source.cdx.json", json.dumps(BOM))

    def test_kept_apart_from_repo_schemas(self):
        """schemas/ holds only repo-risk's own schemas."""
        self.assertFalse(VENDOR_DIR.is_relative_to(SCHEMA_DIR))
        for path in SCHEMA_DIR.rglob("*.schema.json"):
            identifier = json.loads(path.read_text(encoding="utf-8"))["$id"]
            self.assertTrue(identifier.startswith("https://schemas.repo-risk.invalid/"), path)


class ReportTests(ResourceTestCase):
    """validate_resources and data/resource_validation.json."""

    def validate(self, stage: str, **changes: object) -> tuple[dict, dict]:
        """(summary, the stage's entries by key)."""
        summary = validate_resources(self.run_dir, stage, config=CONFIG, **changes)
        document = self.run_dir.read("resource_validation.json")
        self.assertFalse(is_invalid_record(document), document)
        self.assertEqual(validate(document, REPORT_SCHEMA).issues, [])
        return summary, {entry["key"]: entry for entry in document["stages"][stage]["resources"]}

    def test_mixed_run(self):
        """The report is ASCII and valid; the summary names keys and counts only."""
        self.put("data/diffs/a.patch", b"\xff")
        self.put("data/intel.json", '{"k": "\\u202e"}')
        self.put("resolved/npm/caf\u00e9/package-lock.json", "{\u00e9")
        lite = self.validate("lite")[0]
        self.assertEqual([item["key"] for item in lite["invalid_resources"]], ["commit_diff"])
        summary, entries = self.validate("deep")  # reads everything lite does, and the lockfiles
        self.assertLess(max(self.run_dir.data_path("resource_validation.json").read_bytes()), 128)
        self.assertEqual(entries["resolved_lockfile"]["status"], "invalid")
        self.assertEqual((summary["checked_files"], summary["invalid"], summary["flagged"]), (3, 2, 1))
        self.assertEqual([item["key"] for item in summary["invalid_resources"]], ["commit_diff", "resolved_lockfile"])
        for text in ("caf", "a.patch", "intel", "parse"):
            self.assertNotIn(text, json.dumps(summary))

    def test_stages_merge(self):
        """Each stage replaces only its own entry, so a later run describes the new files."""
        self.put("data/diffs/a.patch", b"\xff")
        summary, entries = self.validate("lite")
        self.assertEqual(entries["commit_diff"]["status"], "invalid")
        self.assertEqual(summary["invalid_resources"][0]["files"], 1)
        self.put("findings/code_malware.json", b"\xff")
        self.assertEqual(self.validate("score")[1]["agent_findings"]["status"], "invalid")
        self.put("findings/code_malware.json", json.dumps(CHECKPOINT))
        self.assertEqual(self.validate("score")[1]["agent_findings"]["status"], "ok")
        self.assertEqual(sorted(self.run_dir.read("resource_validation.json")["stages"]), ["lite", "score"])

    def test_agent_findings(self):
        """Prose and fences that score.py accepts are not invalid; findings are read at score only."""
        self.put("findings/code_malware.json", f"Here you go:\n```json\n{json.dumps(CHECKPOINT)}\n```")
        self.assertEqual(self.validate("score")[1]["agent_findings"]["status"], "ok")
        self.put("findings/code_malware.json", '{"title": "x\u200b"}')
        self.assertEqual(self.validate("score")[1]["agent_findings"]["status"], "flagged")
        self.assertNotIn("agent_findings", self.validate("lite")[1])

    def test_entries_without_files(self):
        """Exempt and on-write entries give a reason; checked ones with nothing to check are absent."""
        entries = self.validate("lite")[1] | self.validate("score")[1]
        for key in ("target_source", "scored_output"):
            self.assertEqual(entries[key]["status"], "exempt")
            self.assertTrue(entries[key]["reason"])
            self.assertNotIn("files", entries[key])
        self.assertEqual(entries["agent_findings"]["status"], "absent")

    def test_first_match(self):
        """Specific entries come before the general ones."""
        for rel, key in (
            ("data/scanner_raw/zizmor.json", "zizmor_report"),
            ("data/resource_validation.json", "resource_report"),
            ("data/scored.json", "scored_output"),
            ("data/intel.json", "repo_json"),
            ("data/scanner_raw/x.out", "scanner_text"),
        ):
            self.assertEqual(spec_for(rel).key, key)

    def test_validator_failures(self):
        """Deep nesting is invalid; an unexpected exception is unavailable, never ok."""
        self.put("data/scanner_raw/zizmor.json", "[" * 100_000)
        entry = self.validate("lite")[1]["zizmor_report"]
        self.assertEqual((entry["status"], entry["files"][0]["errors"]), ("invalid", ["nesting too deep"]))
        with mock.patch.dict(VALIDATORS, {ResourceKind.TOOL_JSON: mock.Mock(side_effect=KeyError("secret"))}):
            summary, entries = self.validate("lite")
        self.assertEqual(entries["zizmor_report"]["files"][0]["errors"], ["validator error: KeyError"])
        self.assertEqual(summary["unavailable_resources"], ["zizmor_report"])

    def test_broken_manifest(self):
        """Without a manifest the schema-backed resources are unavailable."""
        summary, entries = self.validate("lite", vendor_dir=self.scratch / "missing")
        self.assertIsNone(entries["osv_scanner_report"]["schema"])
        self.assertEqual(entries["osv_scanner_report"]["status"], "unavailable")
        self.assertEqual(summary["unavailable_resources"], ["osv_scanner_report"])


class AgentCoverageTests(unittest.TestCase):
    """Every file the agents are told to read has a registry entry."""

    @staticmethod
    def normalise(token: str) -> str:
        """A backticked token as a run-relative path."""
        token = re.sub(r"<[^>]*>|\.\.\.", "x", token.removeprefix("RUN/"))
        token = "/".join(segment.split("|")[0] for segment in token.split("/"))
        if token.endswith("/"):
            token += "x"
        if "/" not in token and token.endswith(".json"):
            token = f"{'src' if token in TARGET_FILE_NAMES else 'data'}/{token}"
        return token

    def test_listed_and_mentioned_files(self):
        """Each agent lists its files; lists, mentions and the registry's readers agree."""
        agents = sorted((PLUGIN_ROOT / "agents").glob("rr-*.md"))
        self.assertTrue(agents)
        for agent in agents:
            text = agent.read_text(encoding="utf-8")
            self.assertIn("## Files read (under RUN)", text, agent.stem)
            section = text.split("## Files read (under RUN)")[1].split("\n## ")[0]
            entries = re.findall(r"^- `([^`]+)`$", section, re.M)
            resolved = {spec_for(entry).key for entry in entries if spec_for(entry)}
            with self.subTest(agent=agent.stem):
                self.assertEqual([entry for entry in entries if not spec_for(entry)], [])
                self.assertEqual(resolved, {spec.key for spec in RESOURCES if agent.stem in spec.readers})
            for raw in re.findall(r"`([^`]+)`", re.sub(r"^```.*?^```", "", text, flags=re.M | re.S)):
                token = self.normalise(raw)
                if not token.startswith(RUN_DIRS):
                    continue
                with self.subTest(agent=agent.stem, token=raw):
                    self.assertTrue(any(fnmatchcase(token, entry) or entry.startswith(raw) for entry in entries))


if __name__ == "__main__":
    unittest.main()
