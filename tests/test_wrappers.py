"""Every scripts/ entry point is a thin wrapper around the package, and nothing else lives there."""

from __future__ import annotations

import ast
import subprocess
import sys
import unittest
from pathlib import Path

from repo_risk.core import PLUGIN_ROOT

SCRIPTS = PLUGIN_ROOT / "scripts"
WRAPPERS = sorted([*SCRIPTS.glob("*.py"), *SCRIPTS.glob("*/__main__.py")])
PATH_EDITS = tuple("sys.path." + method for method in ("insert", "append"))


def imports(path: Path) -> list[tuple[str, list[str]]]:
    """Each import statement of a file as (module, imported names)."""
    found = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.ImportFrom):
            found.append((node.module or "", [alias.name for alias in node.names]))
        elif isinstance(node, ast.Import):
            found += [(alias.name, []) for alias in node.names]
    return found


class WrapperTests(unittest.TestCase):
    """The scripts/ directory holds entry points only."""

    def test_only_entry_points(self):
        """No library modules, shims or re-export modules are left."""
        self.assertEqual(sorted(SCRIPTS.rglob("*.py")), WRAPPERS)
        for name in ("common", "extract", "report"):
            self.assertNotIn(SCRIPTS / f"{name}.py", WRAPPERS)

    def test_wrappers_import_only_main(self):
        """Each wrapper imports main from the package and defines nothing."""
        for path in WRAPPERS:
            with self.subTest(path=path.relative_to(SCRIPTS).as_posix()):
                project = [names for module, names in imports(path) if module.startswith("repo_risk.")]
                self.assertEqual(project, [["main"]])
                others = {module for module, _ in imports(path) if not module.startswith("repo_risk.")}
                self.assertLessEqual(others, {"__future__", "sys", "pathlib"})
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for node in ast.walk(tree):
                    self.assertNotIsInstance(node, ast.FunctionDef | ast.ClassDef | ast.Assign)

    def test_no_path_edits(self):
        """Only the wrappers extend sys.path: the package and the tests import repo_risk."""
        for root in ("src", "tests"):
            for path in (PLUGIN_ROOT / root).rglob("*.py"):
                text = path.read_text(encoding="utf-8")
                for needle in PATH_EDITS:
                    self.assertNotIn(needle, text, path)

    def test_help(self):
        """--help works under isolated mode."""
        for path in WRAPPERS:
            target = path.parent if path.name == "__main__.py" else path
            with self.subTest(path=target.name):
                completed = subprocess.run(
                    [sys.executable, "-I", str(target), "--help"], capture_output=True, timeout=60, check=False
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_pipeline_usage(self):
        """The pipeline commands keep their usage lines."""
        usages = {
            "acquire": "usage: acquire.py",
            "collect": "usage: collect.py [-h] [--skip SKIP] run_dir",
            "score": "usage: score.py [-h] [--render] [--out OUT] run_dir",
        }
        for name, usage in usages.items():
            with self.subTest(name=name):
                completed = subprocess.run(
                    [sys.executable, "-I", str(SCRIPTS / f"{name}.py"), "--help"],
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=True,
                )
                self.assertIn(usage, completed.stdout)


if __name__ == "__main__":
    unittest.main()
