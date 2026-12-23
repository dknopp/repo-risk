"""The supply-chain checks as Tools: registration, outcomes, payloads and their schemas."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from repo_risk.checks import PENDING_REVIEW, REGISTRY, Check, pending_review, run_check
from repo_risk.core import PLUGIN_ROOT, HttpError, Run, load_config
from repo_risk.core.run import write_json
from repo_risk.core.validation import validate
from repo_risk.supply_chain.dependencies.sources import empty_config, osv_command, tree_targets
from repo_risk.supply_chain.dependencies.tool import DependenciesTool
from repo_risk.supply_chain.packages import norm_repo
from repo_risk.supply_chain.releases import find_tag, is_patch_bump
from repo_risk.tools import ExternalTool, License, Mode, Results, RunContext, SelfDefinedTool, host_tools

SCRIPTS = PLUGIN_ROOT / "scripts"
SELF_DEFINED_CHECKS = (Check.PACKAGES, Check.INTEL, Check.RELEASES)
DEPENDENCY_KEYS = {
    "engine",
    "osv_scanner",
    "lockfiles",
    "dependency_count",
    "ecosystems",
    "dependencies",
    "non_registry_sources",
    "own_package_candidates",
    "build_and_install_hooks",
    "parse_errors",
    "depsdev_systems",
    "notes",
}
INTEL_KEYS = {
    "dependencies_checked",
    "vulnerable_dependencies",
    "own_package_vulnerabilities",
    "commit_vulnerabilities",
    "vulnerability_details",
    "github_advisories_for_project",
    "repo_security_advisories",
    "malware_hits",
    "historical_malware_in_project",
    "kev_cves",
    "dependency_vuln_severity_counts",
    "socket",
    "notes",
}
TARGET = {"full_name": "octo/demo", "owner": "octo", "repo": "demo", "sha": "0" * 40}


def offline(url, *_args, **_kwargs):
    """A stand-in for any HTTP helper with no network."""
    raise HttpError(0, str(url), "offline")


class RunTestCase(unittest.TestCase):
    """A temporary run directory, and a schema assertion."""

    def setUp(self):
        """An empty run."""
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.run_dir = Run.create(temp_dir.name)

    def assert_valid(self, results: Results) -> None:
        """The record matches the check's schema."""
        record = results.to_json(validate=False)
        issues = validate(record, f"data/{results.check}.schema.json").issues
        self.assertEqual([issue.line() for issue in issues], [])


class RegistrationTests(unittest.TestCase):
    """Every supply-chain check is registered, lite, and allowed or listed as pending."""

    def test_registry(self):
        """Each check is registered under its own name and runs in lite mode."""
        for check in (Check.DEPENDENCIES, *SELF_DEFINED_CHECKS):
            with self.subTest(check=str(check)):
                self.assertEqual(REGISTRY[check].name, check)
                self.assertEqual(REGISTRY[check].mode, Mode.LITE)

    def test_dependencies_is_external(self):
        """dependencies wraps the osv-scanner pinned in config/host-tools.json."""
        tool = REGISTRY[Check.DEPENDENCIES]
        manifest = json.loads((PLUGIN_ROOT / "config" / "host-tools.json").read_text(encoding="utf-8"))
        self.assertIsInstance(tool, ExternalTool)
        self.assertEqual(tool.program, "osv-scanner")
        self.assertEqual(tool.license, License.APACHE_2_0)
        self.assertEqual(tool.pinned_version, manifest["tools"]["osv-scanner"]["version"])

    def test_self_defined_are_pending_review(self):
        """No decision note allows packages, intel or releases yet."""
        for check in SELF_DEFINED_CHECKS:
            with self.subTest(check=str(check)):
                self.assertIsInstance(REGISTRY[check], SelfDefinedTool)
                self.assertIsNone(REGISTRY[check].decision)
                self.assertIn(check, PENDING_REVIEW)
                self.assertIn(check, pending_review())


class DependenciesToolTests(RunTestCase):
    """Every outcome of osv-scanner writes the whole dependencies document."""

    def setUp(self):
        """A source tree with one manifest, and host_tools.ensure patched out."""
        super().setUp()
        self.run_dir.src.mkdir()
        (self.run_dir.src / "package.json").write_text(json.dumps({"name": "app"}), encoding="utf-8")
        patcher = mock.patch.object(host_tools, "ensure", return_value=Path(sys.executable))
        self.ensure = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch.object(DependenciesTool, "report_version", return_value="osv-scanner version: 2.7.1")
        patcher.start()
        self.addCleanup(patcher.stop)

    def check(self, **execute) -> Results:
        """Run the check with execute() patched, and assert what holds in every case."""
        with mock.patch.object(DependenciesTool, "execute", **execute):
            results = run_check(Check.DEPENDENCIES, self.run_dir, config={})
        self.assert_valid(results)
        self.assertEqual(set(results.payload), DEPENDENCY_KEYS)
        document = self.run_dir.read("dependencies.json")
        self.assertEqual(document["status"], document["osv_scanner"]["status"])
        self.assertNotIn("reason", document)
        self.assertNotIn("error", document)
        return results

    def report(self) -> bytes:
        """An osv-scanner report for two files in the source tree."""
        packages = [{"package": {"ecosystem": "npm", "name": "left-pad", "version": "1.3.0"}}]
        source = {"path": str(self.run_dir.src / "package-lock.json"), "type": "lockfile"}
        return json.dumps({"results": [{"source": source, "packages": packages}]}).encode()

    def test_no_source_tree(self):
        """Without src/ the check is skipped and the tool is not looked for."""
        (self.run_dir.src / "package.json").unlink()
        self.run_dir.src.rmdir()
        results = self.check(return_value=None)
        self.assertEqual(results.status, "skipped")
        self.assertEqual(results.payload["osv_scanner"], {"status": "skipped", "reason": "no source tree"})
        self.ensure.assert_not_called()

    def test_not_installed(self):
        """A missing tool is "not installed": own packages are still read, the inventory is empty."""
        message = "osv-scanner: no pinned build for plan9-mips"
        self.ensure.side_effect = host_tools.ToolError(message)
        results = self.check(return_value=None)
        self.assertEqual(results.payload["osv_scanner"], {"status": "not installed", "error": message})
        self.assertIn(message, results.errors)
        self.assertEqual(results.payload["own_package_candidates"][0]["name"], "app")
        self.assertEqual(results.payload["dependencies"], [])

    def test_ok(self):
        """The report fills the inventory; the raw output is an artifact."""
        completed = subprocess.CompletedProcess([], 1, self.report(), b"Error during extraction: x\n")
        results = self.check(return_value=completed)
        record = results.payload["osv_scanner"]
        self.assertEqual(results.status, "ok")
        self.assertEqual(results.payload["dependency_count"], 1)
        self.assertEqual(results.payload["lockfiles"], ["package-lock.json"])
        self.assertEqual(results.payload["parse_errors"], ["Error during extraction: x"])
        self.assertNotIn("report", record)
        self.assertEqual(record["version"], REGISTRY[Check.DEPENDENCIES].pinned_version)
        self.assertEqual(results.artifacts, ["data/scanner_raw/osv-scanner-source.json"])
        self.assertTrue((self.run_dir.root / results.artifacts[0]).is_file())
        self.assertIsNotNone(results.tool_version)

    def test_failed(self):
        """An unexpected exit code is FAILED and gives no inventory."""
        results = self.check(return_value=subprocess.CompletedProcess([], 2, self.report(), b"boom"))
        self.assertEqual(results.status, "failed")
        self.assertEqual(results.payload["osv_scanner"]["exit_code"], 2)
        self.assertIn("stderr_tail", results.payload["osv_scanner"])
        self.assertEqual(results.payload["dependencies"], [])
        self.assertTrue(results.errors)

    def test_timeout_and_error(self):
        """A timeout or an OS error is recorded in the nested record as before."""
        results = self.check(side_effect=subprocess.TimeoutExpired("osv-scanner", 1))
        self.assertEqual(results.payload["osv_scanner"], {"status": "timeout"})
        results = self.check(side_effect=OSError("boom"))
        self.assertEqual(results.payload["osv_scanner"], {"status": "error", "error": "boom"})

    def test_command(self):
        """The command is the one deep mode's OsvScanner builds, with our empty config."""
        tool = REGISTRY[Check.DEPENDENCIES]
        command = tool.command(RunContext(self.run_dir, {}), Path("osv"))
        config_file = Path(command[command.index("--config") + 1])
        self.assertEqual(config_file.parent, self.run_dir.tmp_dir)
        self.assertEqual(config_file.read_text(encoding="utf-8"), "")
        for argument in ("--no-ignore", "--no-call-analysis=all", "--recursive", "node_modules"):
            self.assertIn(argument, command)
        self.assertEqual(command[-1], str(self.run_dir.src))
        self.assertEqual(command, osv_command(Path("osv"), empty_config(self.run_dir), tree_targets(self.run_dir)))


class IntelToolTests(RunTestCase):
    """intel keeps its keys, moves its errors into the envelope and validates."""

    def setUp(self):
        """A target and one dependency, with no Socket key."""
        super().setUp()
        write_json(self.run_dir.data_path("target.json"), TARGET)
        dependency = {"ecosystem": "npm", "name": "x", "version": "1.0.0"}
        # partial fixture: written directly, so it is not checked against dependencies' schema
        write_json(self.run_dir.data_path("dependencies.json"), {"dependencies": [dependency]})
        self.config = load_config()
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(self.config["keys_env"].get("socket", "SOCKET_API_KEY"), None)

    def check(self, osv, ghsa, signals) -> Results:
        """Run intel with the HTTP helpers of its three modules replaced."""
        base = "repo_risk.supply_chain.intel"
        with (
            mock.patch(f"{base}.osv.http_request", osv),
            mock.patch(f"{base}.ghsa.gh_paged", ghsa),
            mock.patch(f"{base}.signals.http_request", signals),
        ):
            results = run_check(Check.INTEL, self.run_dir, config=self.config)
        self.assert_valid(results)
        self.assertEqual(results.status, "ok")
        self.assertEqual(set(results.payload), INTEL_KEYS)
        return results

    def test_malware_hit(self):
        """A MAL- record for a dependency is a malware hit."""

        def osv(url, **_kwargs):
            if url.endswith("/querybatch"):
                return {"results": [{"vulns": [{"id": "MAL-2026-1"}]}]}
            if url.endswith("/vulns/MAL-2026-1"):
                return {"id": "MAL-2026-1", "summary": "Malicious code in x"}
            return {}

        results = self.check(osv, lambda *_args, **_kwargs: [], offline)
        self.assertEqual(results.errors, [])
        self.assertEqual(results.payload["malware_hits"][0]["id"], "MAL-2026-1")
        self.assertTrue(results.payload["vulnerability_details"]["MAL-2026-1"]["is_malware"])

    def test_offline(self):
        """Failed lookups are listed in the envelope's errors."""
        results = self.check(offline, offline, offline)
        self.assertTrue(results.errors)
        self.assertEqual(self.run_dir.read("intel.json")["errors"], results.errors)


class PackagesToolTests(RunTestCase):
    """packages with no network, and the repository URL forms."""

    def test_offline(self):
        """Nothing is found; the failed lookups are in the envelope's errors."""
        write_json(self.run_dir.data_path("target.json"), TARGET)
        with mock.patch("repo_risk.supply_chain.packages.depsdev.http_request", offline):
            results = run_check(Check.PACKAGES, self.run_dir, config={})
        self.assert_valid(results)
        self.assertEqual(results.payload["own_packages"], [])
        self.assertEqual(results.payload["other_packages_claiming_this_repo"]["count"], 0)
        self.assertTrue(results.errors)
        self.assertNotIn("errors", results.payload)

    def test_norm_repo(self):
        """GitHub URL forms reduce to owner/repo."""
        self.assertEqual(norm_repo("git+https://github.com/A/B.git#x"), "a/b")
        self.assertEqual(norm_repo("git@github.com:a/b"), "a/b")


class ReleasesToolTests(RunTestCase):
    """releases without any registry to ask."""

    def check(self) -> Results:
        """Run releases and validate the record."""
        results = run_check(Check.RELEASES, self.run_dir, config=load_config())
        self.assert_valid(results)
        self.assertEqual(results.status, "ok")
        self.assertEqual(results.errors, [])
        self.assertEqual(results.payload["hard_gate_candidates"], [])
        return results

    def test_no_packages(self):
        """With no own packages there is nothing to analyse."""
        self.assertEqual(self.check().payload["packages"], [])

    def test_unsupported_ecosystem(self):
        """An ecosystem without an analyser is unassessable."""
        write_json(self.run_dir.data_path("packages.json"), {"own_packages": [{"ecosystem": "Hex", "name": "x"}]})
        self.assertEqual(self.check().payload["packages"][0]["status"], "unassessable")

    def test_version_helpers(self):
        """Patch bumps and tag naming."""
        self.assertTrue(is_patch_bump("1.2.3", "1.2.4"))
        self.assertEqual(find_tag({"v1.0.0": "abc"}, "x", "1.0.0"), "v1.0.0")


class WrapperTests(unittest.TestCase):
    """Each entry point under scripts/ finds the package under python -I."""

    def test_help(self):
        """--help prints usage and exits 0."""
        for name in ("dependencies", "packages.py", "intel.py", "releases.py", "host_tools.py"):
            with self.subTest(name):
                completed = subprocess.run(
                    [sys.executable, "-I", str(SCRIPTS / name), "--help"],
                    capture_output=True,
                    timeout=60,
                    check=False,
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertTrue(completed.stdout.startswith(b"usage:"), completed.stdout)


if __name__ == "__main__":
    unittest.main()
