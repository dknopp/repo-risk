import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))

import common  # noqa: E402
import intel  # noqa: E402
import licenses  # noqa: E402
import lockfiles  # noqa: E402
import score  # noqa: E402
import workflows  # noqa: E402


def make_tar(path, members):
    with tarfile.open(path, "w:gz") as t:
        for name, kind, payload in members:
            info = tarfile.TarInfo(name)
            if kind == "file":
                data = payload.encode()
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = payload
                t.addfile(info)


class SafeExtractTests(unittest.TestCase):
    def test_refuses_traversal_symlinks_and_absolute(self):
        with tempfile.TemporaryDirectory() as d:
            arc = os.path.join(d, "a.tgz")
            make_tar(arc, [
                ("root/ok.txt", "file", "hello"),
                ("root/../../evil.txt", "file", "x"),
                ("/abs.txt", "file", "x"),
                ("root/link", "symlink", "/etc/passwd"),
                ("root/sub/deep.js", "file", "y"),
            ])
            out = os.path.join(d, "out")
            rep = common.safe_extract(arc, out, strip_components=1)
            self.assertTrue(os.path.isfile(os.path.join(out, "ok.txt")))
            self.assertTrue(os.path.isfile(os.path.join(out, "sub", "deep.js")))
            self.assertFalse(os.path.exists(os.path.join(d, "evil.txt")))
            self.assertFalse(os.path.exists(os.path.join(out, "link")))
            self.assertEqual(rep["files"], 2)
            self.assertEqual(len(rep["skipped_links"]), 1)
            self.assertGreaterEqual(len(rep["skipped_unsafe"]), 2)


class GitBlobTests(unittest.TestCase):
    def test_matches_git_hash_object(self):
        data = b"console.log('hi')\n"
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "f")
            with open(p, "wb") as f:
                f.write(data)
            expected = subprocess.run(["git", "hash-object", p], capture_output=True, text=True).stdout.strip()
        self.assertEqual(common.git_blob_sha1(data), expected)


class LicenseTests(unittest.TestCase):
    def test_classify(self):
        c = licenses.classify_expr
        self.assertEqual(c("MIT"), "permissive")
        self.assertEqual(c("Apache-2.0 OR GPL-3.0-only"), "permissive")
        self.assertEqual(c("MIT AND GPL-3.0-only"), "strong_copyleft")
        self.assertEqual(c("AGPL-3.0-or-later"), "network_copyleft")
        self.assertEqual(c("LGPL-2.1-only"), "weak_copyleft")
        self.assertEqual(c("GPL-2.0-only WITH Classpath-exception-2.0"), "weak_copyleft")
        self.assertEqual(c("BUSL-1.1"), "source_available")
        self.assertEqual(c("BSL-1.0"), "permissive")
        self.assertEqual(c("PolyForm-Noncommercial-1.0.0"), "non_commercial")
        self.assertEqual(c("NOASSERTION"), "unknown")
        self.assertEqual(c(None), "unknown")


class CvssTests(unittest.TestCase):
    def test_known_scores(self):
        self.assertEqual(intel.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(intel.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        self.assertEqual(intel.cvss3_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"), 5.5)
        self.assertIsNone(intel.cvss3_score("garbage"))


class LockfileTests(unittest.TestCase):
    def test_package_lock_v3(self):
        inv = lockfiles.Inv()
        text = json.dumps({"lockfileVersion": 3, "packages": {
            "": {"dependencies": {"a": "^1"}},
            "node_modules/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"},
            "node_modules/@s/b": {"version": "2.0.0", "hasInstallScript": True, "dev": True},
            "node_modules/a/node_modules/c": {"version": "3.0.0", "resolved": "git+ssh://git@github.com/x/c.git"},
        }})
        lockfiles.parse_package_lock(inv, "package-lock.json", text)
        names = {(d["name"], d["version"]) for d in inv.deps.values()}
        self.assertEqual(names, {("a", "1.0.0"), ("@s/b", "2.0.0"), ("c", "3.0.0")})
        self.assertTrue(inv.deps[("npm", "a", "1.0.0")]["direct"])
        self.assertEqual(len(inv.install_script_deps), 1)
        self.assertEqual(len(inv.non_registry_sources), 1)

    def test_yarn_v1_and_berry(self):
        inv = lockfiles.Inv()
        lockfiles.parse_yarn_lock(inv, "yarn.lock", '"@babel/core@^7.0.0", "@babel/core@^7.1.0":\n  version "7.2.0"\n  resolved "https://registry.yarnpkg.com/x"\n\nlodash@^4:\n  version "4.17.21"\n')
        lockfiles.parse_yarn_lock(inv, "b/yarn.lock", '"left-pad@npm:^1.0.0":\n  version: 1.3.0\n  resolution: "left-pad@npm:1.3.0"\n')
        names = {(d["name"], d["version"]) for d in inv.deps.values()}
        self.assertIn(("@babel/core", "7.2.0"), names)
        self.assertIn(("lodash", "4.17.21"), names)
        self.assertIn(("left-pad", "1.3.0"), names)

    def test_pnpm(self):
        inv = lockfiles.Inv()
        lockfiles.parse_pnpm_lock(inv, "pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  '@types/node@20.1.0':\n    resolution: {}\n  lodash@4.17.21:\n    resolution: {}\n  /old/1.2.3:\n    x: y\n")
        names = {(d["name"], d["version"]) for d in inv.deps.values()}
        self.assertEqual(names, {("@types/node", "20.1.0"), ("lodash", "4.17.21"), ("old", "1.2.3")})

    def test_cargo_and_go(self):
        inv = lockfiles.Inv()
        lockfiles.parse_toml_packages(inv, "Cargo.lock", '[[package]]\nname = "me"\nversion = "0.1.0"\n\n[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n', "crates.io")
        lockfiles.parse_go(inv, "go.sum", "github.com/a/b v1.2.3 h1:x=\ngithub.com/a/b v1.2.3/go.mod h1:y=\n", {"github.com/a/b"})
        names = {(d["ecosystem"], d["name"], d["version"]) for d in inv.deps.values()}
        self.assertEqual(names, {("crates.io", "serde", "1.0.0"), ("Go", "github.com/a/b", "1.2.3")})

    def test_test_dir_flag(self):
        inv = lockfiles.Inv()
        lockfiles.parse_requirements(inv, "tests/fixtures/requirements.txt", "evil==1.0\n")
        self.assertTrue(next(iter(inv.deps.values()))["in_test_dir"])


class WorkflowTests(unittest.TestCase):
    def test_pwn_request_and_injection(self):
        wf = """on:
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
        r = workflows.analyse(".github/workflows/x.yml", wf)
        types = {f["type"] for f in r["findings"]}
        self.assertTrue(r["privileged_trigger"])
        self.assertIn("untrusted_checkout_in_privileged_workflow", types)
        self.assertIn("script_injection", types)
        self.assertEqual([u["action"] for u in r["unpinned_third_party"]], ["some/action@v1"])


class ScoreTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.run = common.Run(self.d.name).ensure()
        os.makedirs(self.run.src)
        with open(os.path.join(self.run.src, "a.js"), "w") as f:
            f.write("line1\nconst x = evil();\nline3\n")
        common.write_json(self.run.data_path("target.json"), {"full_name": "o/r", "owner": "o", "repo": "r", "ref": "v1",
                                                              "ref_type": "latest_release", "sha": "0" * 40})

    def tearDown(self):
        self.d.cleanup()

    def test_evidence_verification(self):
        ok = score.verify_evidence(self.run, {"type": "file", "path": "src/a.js", "line_start": 2, "quote": "const x = evil();"})
        self.assertTrue(ok["verified"])
        bad_quote = score.verify_evidence(self.run, {"type": "file", "path": "src/a.js", "line_start": 2, "quote": "not there"})
        self.assertFalse(bad_quote["verified"])
        traversal = score.verify_evidence(self.run, {"type": "file", "path": "../../etc/passwd", "line_start": 1})
        self.assertFalse(traversal["verified"])
        bad_line = score.verify_evidence(self.run, {"type": "file", "path": "src/a.js", "line_start": 99})
        self.assertFalse(bad_line["verified"])

    def _write(self, cp, obj):
        with open(os.path.join(self.run.findings, f"{cp}.json"), "w") as f:
            f.write(obj if isinstance(obj, str) else json.dumps(obj))

    def test_gate_requires_verified_evidence_and_caps(self):
        self._write("code_malware", {"requirements_assessed": {"R3": "flagged"}, "findings": [
            {"requirement": "R3", "title": "fake gate", "severity": "critical", "confidence": "high", "status": "flagged",
             "hard_gate": "malicious_code_confirmed",
             "evidence": [{"type": "file", "path": "src/a.js", "line_start": 2, "quote": "something else"}]}]})
        self._write("contributors", "Here you go:\n" + json.dumps({"requirements_assessed": {"R8": "flagged"}, "findings": [
            {"requirement": "R8", "title": "x", "severity": "critical", "confidence": "high", "status": "flagged",
             "evidence": [{"type": "url", "url": "https://example.com"}]}]}))
        s = score.score(self.run)
        self.assertEqual(s["overall"]["hard_gates"], [])
        self.assertLessEqual(s["requirements"]["R8"]["score"], 6.9)
        f = next(x for x in s["findings"] if x["title"] == "fake gate")
        self.assertEqual(f["confidence"], "low")
        self.assertEqual(s["requirements"]["R5"]["status"], "unassessable")

    def test_known_malware_is_deterministic_gate(self):
        common.write_json(self.run.data_path("intel.json"), {"malware_hits": [{"source": "OSV", "id": "MAL-1", "package": "npm:x@1"}]})
        s = score.score(self.run)
        self.assertEqual(s["overall"]["rating"], "High (Block)")

    def test_verified_gate_accepted(self):
        self._write("code_malware", {"requirements_assessed": {"R3": "flagged"}, "findings": [
            {"requirement": "R3", "title": "real", "severity": "critical", "confidence": "high", "status": "flagged",
             "hard_gate": "malicious_code_confirmed",
             "evidence": [{"type": "file", "path": "src/a.js", "line_start": 2, "line_end": 2, "quote": "const x = evil();"}]}]})
        s = score.score(self.run)
        self.assertEqual(s["overall"]["rating"], "High (Block)")


class TargetParseTests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(common.parse_github("https://github.com/a/b.git"), ("a", "b"))
        self.assertEqual(common.parse_github("github.com/a/b/"), ("a", "b"))
        self.assertEqual(common.parse_github("a/b"), ("a", "b"))
        with self.assertRaises(ValueError):
            common.parse_github("https://gitlab.com/a/b")


if __name__ == "__main__":
    unittest.main()
