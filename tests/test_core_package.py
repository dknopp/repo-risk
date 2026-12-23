"""The repo_risk.core package and the scripts/ shims over it."""

from __future__ import annotations

import ast
import importlib
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "scripts"))

import common  # noqa: E402
import extract  # noqa: E402

from repo_risk import core  # noqa: E402
from repo_risk.core import extract as core_extract  # noqa: E402

FORMER_COMMON_API = (
    "BINARY_SHARE",
    "DEFAULT_CONFIG",
    "GITHUB_RE",
    "HTTP_FORBIDDEN",
    "HTTP_RETRYABLE",
    "HttpError",
    "LOGGER",
    "MAX_RETRY_WAIT",
    "PLUGIN_ROOT",
    "Run",
    "SECONDS_PER_DAY",
    "SKIP_DIRS",
    "Status",
    "USER_AGENT",
    "USER_CONFIG",
    "WINDOWS_LONG_PATH",
    "all_dependencies",
    "days_between",
    "download",
    "gh_get",
    "gh_headers",
    "gh_paged",
    "git",
    "git_blob_sha1",
    "github_token",
    "hardened_git_env",
    "hardened_git_flags",
    "has_history",
    "http_request",
    "is_binary_bytes",
    "load_config",
    "log",
    "long_path",
    "main_guard",
    "now_iso",
    "own_packages",
    "parse_github",
    "parse_time",
    "read_text",
    "run_from_argv",
    "safe_call",
    "sha256_file",
    "walk_files",
    "write_json",
)


class CorePackageTest(unittest.TestCase):
    """The package keeps the former common API and depends on nothing else in the project."""

    def test_plugin_root_is_repository_root(self):
        """PLUGIN_ROOT still resolves to the repository root."""
        self.assertTrue((core.PLUGIN_ROOT / ".claude-plugin").is_dir())
        self.assertEqual(core.PLUGIN_ROOT, ROOT)
        self.assertTrue(core.DEFAULT_CONFIG.is_file())

    def test_common_shim_reexports_former_api(self):
        """Every former public name of common is the core object."""
        for name in FORMER_COMMON_API:
            self.assertIs(getattr(common, name), getattr(core, name), name)
        self.assertEqual(sorted(core.__all__), sorted(FORMER_COMMON_API))
        self.assertEqual(sorted(common.__all__), sorted(FORMER_COMMON_API))
        # the submodule, not an attribute: core.git is the git() function
        http_module = importlib.import_module("repo_risk.core.http")
        self.assertIs(common._github_token_cache, http_module._github_token_cache)

    def test_extract_shim_reexports(self):
        """The extract shim exposes the core functions, private ones included."""
        self.assertIs(extract.safe_extract, core_extract.safe_extract)
        self.assertIs(extract._safe_rel, core_extract._safe_rel)

    def test_core_imports_nothing_else_from_project(self):
        """Core modules import only the standard library, each other and the JSON Schema validator (#3)."""
        for path in sorted((ROOT / "src" / "repo_risk" / "core").rglob("*.py")):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.ImportFrom):
                    self.assertEqual(node.level, 0, f"{path.name}: relative import of {node.module}")
                    modules = [node.module]
                elif isinstance(node, ast.Import):
                    modules = [alias.name for alias in node.names]
                else:
                    continue
                for module in modules:
                    allowed = (
                        module.split(".")[0] in sys.stdlib_module_names
                        or module.split(".")[0] in {"jsonschema", "referencing"}  # issue #3: schema validation
                        or module == "repo_risk.core"
                        or module.startswith("repo_risk.core.")
                    )
                    self.assertTrue(allowed, f"{path.name}: imports {module}")

    def test_scripts_start_under_isolated_mode(self):
        """The shims add src themselves: `python -I` puts nothing of the project on sys.path."""
        for script, expected in (("inventory.py", "run_dir"), ("acquire.py", "usage: acquire.py")):
            completed = subprocess.run(
                [sys.executable, "-I", str(ROOT / "scripts" / script), "--help"],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertIn(expected, completed.stdout)


if __name__ == "__main__":
    unittest.main()
