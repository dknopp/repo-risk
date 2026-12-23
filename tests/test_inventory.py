"""The inventory check: its facts and leads, the record it writes and its registry entry."""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import unittest

from repo_risk.checks import PENDING_REVIEW, REGISTRY, Check, pending_review, run_check
from repo_risk.core import PLUGIN_ROOT, Run, Status
from repo_risk.core.validation import to_plain, validate
from repo_risk.source.inventory import PATTERNS, scan_tree
from repo_risk.source.inventory.constants import NOISY_CAP
from repo_risk.tools import Mode, SelfDefinedTool

SCHEMA = "data/inventory.schema.json"
KEYS = {
    "ok",
    "files",
    "bytes",
    "top_extensions",
    "agent_instruction_files",
    "build_and_config_files",
    "binary_files",
    "binary_files_in_test_dirs",
    "large_files",
    "unminified_long_line_files",
    "hidden_unicode",
    "pattern_counts",
    "leads",
    "notes",
}
FIXTURE = {
    "package.json": b'{"name": "x"}\n',
    "setup.py": b'import urllib.request\nexec(compile(base64.b64decode(x), "f", "exec"))\n',
    "a.js": 'const a = "\u202e";\n'.encode(),
    "CLAUDE.md": b"# agent\n",
    "tests/fixtures/x.bin": b"\x7fELF\x00\x00",
    "src/many.py": b"subprocess.run(x)\n" * 45,
}


class InventoryTests(unittest.TestCase):
    """run_check(Check.INVENTORY) over a small source tree."""

    def setUp(self):
        """An empty temporary run."""
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.run_dir = Run.create(temp_dir.name)

    def write_tree(self):
        """Put the fixture files in the source tree."""
        for name, content in FIXTURE.items():
            path = self.run_dir.src / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)

    def test_fixture_tree(self):
        """The payload keys, leads, binaries and capped noisy patterns."""
        self.write_tree()
        with self.assertLogs("repo-risk") as logs:
            results = run_check(Check.INVENTORY, self.run_dir, config={})
        record = results.to_json()
        self.assertEqual(validate(to_plain(record), SCHEMA).issues, [])
        self.assertEqual(self.run_dir.read("inventory.json")["status"], "ok")
        self.assertEqual(results.tool, "repo-risk")
        self.assertEqual(set(results.payload), KEYS)
        self.assertEqual(record["normalized_findings"], [])
        leads = {(lead["pattern"], lead["path"]) for lead in results.payload["leads"]}
        self.assertIn(("decode_exec", "setup.py"), leads)
        self.assertEqual({path for name, path in leads if name == "install_time_network"}, {"setup.py"})
        self.assertEqual(results.payload["hidden_unicode"][0]["chars"], ["U+202E"])
        binary = results.payload["binary_files"][0]
        self.assertEqual((binary["kind"], binary["in_test_or_fixture_dir"]), ("ELF executable", True))
        self.assertEqual(results.payload["binary_files_in_test_dirs"], [binary])
        self.assertIn("CLAUDE.md", results.payload["agent_instruction_files"])
        self.assertLessEqual({"package.json", "setup.py"}, set(results.payload["build_and_config_files"]))
        self.assertEqual(results.payload["pattern_counts"]["process_spawn"], 45)
        kept = [lead for lead in results.payload["leads"] if lead["pattern"] == "process_spawn"]
        self.assertEqual(len(kept), NOISY_CAP)
        self.assertRegex(logs.output[0], rf"inventory: {len(FIXTURE)} files, 1 binary, \d+ leads, 1 hidden-unicode")
        self.assertEqual(scan_tree(self.run_dir.src).files, len(FIXTURE))

    def test_no_source_tree(self):
        """Without src the check is failed, and nothing is logged."""
        with self.assertNoLogs("repo-risk"):
            results = run_check(Check.INVENTORY, self.run_dir, config={})
        self.assertEqual(results.status, Status.FAILED)
        self.assertEqual(results.payload, {"ok": False, "error": "no source tree"})
        self.assertEqual(results.errors, ["no source tree"])
        self.assertEqual(validate(to_plain(results.to_json()), SCHEMA).issues, [])

    def test_registry(self):
        """A lite self-defined check pending review."""
        tool = REGISTRY[Check.INVENTORY]
        self.assertIsInstance(tool, SelfDefinedTool)
        self.assertIsNone(tool.decision)
        self.assertIn(Check.INVENTORY, PENDING_REVIEW)
        self.assertIn(Check.INVENTORY, pending_review())
        self.assertEqual(tool.mode, Mode.LITE)

    def test_patterns(self):
        """Pattern ids are unique and every regex compiles."""
        self.assertEqual(len({pattern[0] for pattern in PATTERNS}), len(PATTERNS))
        for _, _, regex in PATTERNS:
            re.compile(regex)

    def test_wrapper(self):
        """scripts/inventory.py runs under isolated mode and writes the record."""
        self.write_tree()
        script = PLUGIN_ROOT / "scripts" / "inventory.py"
        completed = subprocess.run(
            [sys.executable, "-I", str(script), str(self.run_dir.root)], capture_output=True, check=False
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(self.run_dir.read("inventory.json")["check"], "inventory")


if __name__ == "__main__":
    unittest.main()
