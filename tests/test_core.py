"""Unit tests for the lite-mode collectors, the scorer and the shared helpers."""

import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))

import common  # noqa: E402
import extract  # noqa: E402
import intel  # noqa: E402
import licenses  # noqa: E402
import lockfiles  # noqa: E402
import score  # noqa: E402
import workflows  # noqa: E402


def make_tar(path, members):
    """Write a .tar.gz at path from (name, "file" | "symlink", payload) members."""
    with tarfile.open(path, "w:gz") as archive:
        for name, kind, payload in members:
            member = tarfile.TarInfo(name)
            if kind == "file":
                content = payload.encode()
                member.size = len(content)
                archive.addfile(member, io.BytesIO(content))
            elif kind == "symlink":
                member.type = tarfile.SYMTYPE
                member.linkname = payload
                archive.addfile(member)


class SafeExtractTests(unittest.TestCase):
    """Archive extraction refuses anything that could escape the output directory."""

    def test_refuses_traversal_symlinks_and_absolute(self):
        """Traversal, absolute paths and symlinks are skipped; ordinary files are kept."""
        with tempfile.TemporaryDirectory() as temp_dir:
            archive = Path(temp_dir) / "a.tgz"
            make_tar(
                archive,
                [
                    ("root/ok.txt", "file", "hello"),
                    ("root/../../evil.txt", "file", "x"),
                    ("/abs.txt", "file", "x"),
                    ("root/link", "symlink", "/etc/passwd"),
                    ("root/sub/deep.js", "file", "y"),
                ],
            )
            out = Path(temp_dir) / "out"
            report = extract.safe_extract(archive, out, strip_components=1)
            self.assertTrue((out / "ok.txt").is_file())
            self.assertTrue((out / "sub" / "deep.js").is_file())
            self.assertFalse((Path(temp_dir) / "evil.txt").exists())
            self.assertFalse((out / "link").exists())
            self.assertEqual(report["files"], 2)
            self.assertEqual(len(report["skipped_links"]), 1)
            self.assertGreaterEqual(len(report["skipped_unsafe"]), 2)


class GitBlobTests(unittest.TestCase):
    """git_blob_sha1 agrees with git itself."""

    def test_matches_git_hash_object(self):
        """The blob id matches `git hash-object`."""
        content = b"console.log('hi')\n"
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "f"
            path.write_bytes(content)
            expected = subprocess.run(
                ["git", "hash-object", str(path)], capture_output=True, text=True, check=False
            ).stdout.strip()
        self.assertEqual(common.git_blob_sha1(content), expected)


class LicenseTests(unittest.TestCase):
    """SPDX expressions map to the right commercial-use category."""

    def test_classify(self):
        """OR takes the least restrictive choice, AND the most restrictive obligation."""
        classify = licenses.classify_expr
        self.assertEqual(classify("MIT"), "permissive")
        self.assertEqual(classify("Apache-2.0 OR GPL-3.0-only"), "permissive")
        self.assertEqual(classify("MIT AND GPL-3.0-only"), "strong_copyleft")
        self.assertEqual(classify("AGPL-3.0-or-later"), "network_copyleft")
        self.assertEqual(classify("LGPL-2.1-only"), "weak_copyleft")
        self.assertEqual(classify("GPL-2.0-only WITH Classpath-exception-2.0"), "weak_copyleft")
        self.assertEqual(classify("BUSL-1.1"), "source_available")
        self.assertEqual(classify("BSL-1.0"), "permissive")
        self.assertEqual(classify("PolyForm-Noncommercial-1.0.0"), "non_commercial")
        self.assertEqual(classify("NOASSERTION"), "unknown")
        self.assertEqual(classify(None), "unknown")


class CvssTests(unittest.TestCase):
    """CVSS v3 base scores follow the FIRST specification."""

    def test_known_scores(self):
        """Known vectors give their published scores; garbage gives None."""
        self.assertEqual(intel.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(intel.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        self.assertEqual(intel.cvss3_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"), 5.5)
        self.assertIsNone(intel.cvss3_score("garbage"))


class LockfileTests(unittest.TestCase):
    """Lockfile parsers read dependencies as text."""

    def test_package_lock_v3(self):
        """package-lock v3: direct flags, install scripts and non-registry sources."""
        inv = lockfiles.Inv()
        text = json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"a": "^1"}},
                    "node_modules/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"},
                    "node_modules/@s/b": {"version": "2.0.0", "hasInstallScript": True, "dev": True},
                    "node_modules/a/node_modules/c": {
                        "version": "3.0.0",
                        "resolved": "git+ssh://git@github.com/x/c.git",
                    },
                },
            }
        )
        lockfiles.parse_package_lock(inv, "package-lock.json", text)
        names = {(dep["name"], dep["version"]) for dep in inv.deps.values()}
        self.assertEqual(names, {("a", "1.0.0"), ("@s/b", "2.0.0"), ("c", "3.0.0")})
        self.assertTrue(inv.deps[("npm", "a", "1.0.0")]["direct"])
        self.assertEqual(len(inv.install_script_deps), 1)
        self.assertEqual(len(inv.non_registry_sources), 1)

    def test_yarn_v1_and_berry(self):
        """Classic and berry yarn.lock entries are both read."""
        inv = lockfiles.Inv()
        lockfiles.parse_yarn_lock(
            inv,
            "yarn.lock",
            '"@babel/core@^7.0.0", "@babel/core@^7.1.0":\n  version "7.2.0"\n'
            '  resolved "https://registry.yarnpkg.com/x"\n\nlodash@^4:\n  version "4.17.21"\n',
        )
        lockfiles.parse_yarn_lock(
            inv, "b/yarn.lock", '"left-pad@npm:^1.0.0":\n  version: 1.3.0\n  resolution: "left-pad@npm:1.3.0"\n'
        )
        names = {(dep["name"], dep["version"]) for dep in inv.deps.values()}
        self.assertIn(("@babel/core", "7.2.0"), names)
        self.assertIn(("lodash", "4.17.21"), names)
        self.assertIn(("left-pad", "1.3.0"), names)

    def test_pnpm(self):
        """pnpm-lock package keys, scoped and legacy, are read."""
        inv = lockfiles.Inv()
        lockfiles.parse_pnpm_lock(
            inv,
            "pnpm-lock.yaml",
            "lockfileVersion: '9.0'\npackages:\n  '@types/node@20.1.0':\n    resolution: {}\n"
            "  lodash@4.17.21:\n    resolution: {}\n  /old/1.2.3:\n    x: y\n",
        )
        names = {(dep["name"], dep["version"]) for dep in inv.deps.values()}
        self.assertEqual(names, {("@types/node", "20.1.0"), ("lodash", "4.17.21"), ("old", "1.2.3")})

    def test_cargo_and_go(self):
        """Cargo.lock skips workspace members; go.sum skips go.mod-only lines."""
        inv = lockfiles.Inv()
        lockfiles.parse_toml_packages(
            inv,
            "Cargo.lock",
            '[[package]]\nname = "me"\nversion = "0.1.0"\n\n[[package]]\nname = "serde"\nversion = "1.0.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n',
            "crates.io",
        )
        lockfiles.parse_go(
            inv, "go.sum", "github.com/a/b v1.2.3 h1:x=\ngithub.com/a/b v1.2.3/go.mod h1:y=\n", {"github.com/a/b"}
        )
        names = {(dep["ecosystem"], dep["name"], dep["version"]) for dep in inv.deps.values()}
        self.assertEqual(names, {("crates.io", "serde", "1.0.0"), ("Go", "github.com/a/b", "1.2.3")})

    def test_test_dir_flag(self):
        """Dependencies seen only in test directories are flagged as such."""
        inv = lockfiles.Inv()
        lockfiles.parse_requirements(inv, "tests/fixtures/requirements.txt", "evil==1.0\n")
        self.assertTrue(next(iter(inv.deps.values()))["in_test_dir"])


class WorkflowTests(unittest.TestCase):
    """GitHub Actions workflow analysis."""

    def test_pwn_request_and_injection(self):
        """A pull_request_target checkout of PR code and a script injection are both found."""
        workflow = """on:
  pull_request_target:
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: some/action@v1
      - run: echo "${{ github.event.pull_request.title }}"
"""
        result = workflows.analyse(".github/workflows/x.yml", workflow)
        types = {finding["type"] for finding in result["findings"]}
        self.assertTrue(result["privileged_trigger"])
        self.assertIn("untrusted_checkout_in_privileged_workflow", types)
        self.assertIn("script_injection", types)
        self.assertEqual([action["action"] for action in result["unpinned_third_party"]], ["some/action@v1"])


class ScoreTests(unittest.TestCase):
    """Scoring verifies evidence before it trusts a finding."""

    def setUp(self):
        """Create a run directory with one source file and a target."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.run = common.Run.create(self.temp_dir.name)
        self.run.src.mkdir(parents=True)
        (self.run.src / "a.js").write_text("line1\nconst x = evil();\nline3\n")
        common.write_json(
            self.run.data_path("target.json"),
            {"full_name": "o/r", "owner": "o", "repo": "r", "ref": "v1", "ref_type": "latest_release", "sha": "0" * 40},
        )

    def tearDown(self):
        """Remove the run directory."""
        self.temp_dir.cleanup()

    def test_evidence_verification(self):
        """File evidence must exist, stay inside the run and quote the cited line."""
        ok = score.verify_evidence(
            self.run, {"type": "file", "path": "src/a.js", "line_start": 2, "quote": "const x = evil();"}
        )
        self.assertTrue(ok["verified"])
        bad_quote = score.verify_evidence(
            self.run, {"type": "file", "path": "src/a.js", "line_start": 2, "quote": "not there"}
        )
        self.assertFalse(bad_quote["verified"])
        traversal = score.verify_evidence(self.run, {"type": "file", "path": "../../etc/passwd", "line_start": 1})
        self.assertFalse(traversal["verified"])
        bad_line = score.verify_evidence(self.run, {"type": "file", "path": "src/a.js", "line_start": 99})
        self.assertFalse(bad_line["verified"])

    def _write(self, checkpoint, content):
        text = content if isinstance(content, str) else json.dumps(content)
        (self.run.findings / f"{checkpoint}.json").write_text(text)

    def test_gate_requires_verified_evidence_and_caps(self):
        """Unverified gates are dropped and unsupported findings lose confidence."""
        self._write(
            "code_malware",
            {
                "requirements_assessed": {"R3": "flagged"},
                "findings": [
                    {
                        "requirement": "R3",
                        "title": "fake gate",
                        "severity": "critical",
                        "confidence": "high",
                        "status": "flagged",
                        "hard_gate": "malicious_code_confirmed",
                        "evidence": [{"type": "file", "path": "src/a.js", "line_start": 2, "quote": "something else"}],
                    }
                ],
            },
        )
        self._write(
            "contributors",
            "Here you go:\n"
            + json.dumps(
                {
                    "requirements_assessed": {"R8": "flagged"},
                    "findings": [
                        {
                            "requirement": "R8",
                            "title": "x",
                            "severity": "critical",
                            "confidence": "high",
                            "status": "flagged",
                            "evidence": [{"type": "url", "url": "https://example.com"}],
                        }
                    ],
                }
            ),
        )
        scored = score.score(self.run)
        self.assertEqual(scored["overall"]["hard_gates"], [])
        self.assertLessEqual(scored["requirements"]["R8"]["score"], 6.9)
        finding = next(entry for entry in scored["findings"] if entry["title"] == "fake gate")
        self.assertEqual(finding["confidence"], "low")
        self.assertEqual(scored["requirements"]["R5"]["status"], "unassessable")

    def test_known_malware_is_deterministic_gate(self):
        """A known-malware hit blocks without any subagent finding."""
        common.write_json(
            self.run.data_path("intel.json"), {"malware_hits": [{"source": "OSV", "id": "MAL-1", "package": "npm:x@1"}]}
        )
        scored = score.score(self.run)
        self.assertEqual(scored["overall"]["rating"], "High (Block)")

    def test_verified_gate_accepted(self):
        """A hard gate with verified evidence blocks."""
        self._write(
            "code_malware",
            {
                "requirements_assessed": {"R3": "flagged"},
                "findings": [
                    {
                        "requirement": "R3",
                        "title": "real",
                        "severity": "critical",
                        "confidence": "high",
                        "status": "flagged",
                        "hard_gate": "malicious_code_confirmed",
                        "evidence": [
                            {
                                "type": "file",
                                "path": "src/a.js",
                                "line_start": 2,
                                "line_end": 2,
                                "quote": "const x = evil();",
                            }
                        ],
                    }
                ],
            },
        )
        scored = score.score(self.run)
        self.assertEqual(scored["overall"]["rating"], "High (Block)")


class TargetParseTests(unittest.TestCase):
    """GitHub target strings are parsed into owner and repo."""

    def test_parse(self):
        """URLs, host paths and owner/repo all parse; other hosts are refused."""
        self.assertEqual(common.parse_github("https://github.com/a/b.git"), ("a", "b"))
        self.assertEqual(common.parse_github("github.com/a/b/"), ("a", "b"))
        self.assertEqual(common.parse_github("a/b"), ("a", "b"))
        with self.assertRaises(ValueError):
            common.parse_github("https://gitlab.com/a/b")


if __name__ == "__main__":
    unittest.main()
