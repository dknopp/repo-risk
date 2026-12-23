"""validate_run, scripts/validate.py and the skill's use of it."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from repo_risk.core import PLUGIN_ROOT, Run
from repo_risk.core.validation import is_invalid_record
from repo_risk.handoff.stages import ConfigPaths, Stage, check_configs, validate_run

TARGET = {"full_name": "o/r", "owner": "o", "repo": "r", "ref": "v1", "ref_type": "latest_release", "sha": "0" * 40}
LITE_STATUS = {"mode": {"mode": "lite", "requested": "lite"}, "collectors": [], "failed": []}
RESOURCE_CONFIG = {"history": {"max_diff_kb": 1}}


def contract_example() -> dict:
    """The example findings object in the output contract."""
    contract = (PLUGIN_ROOT / "skills/repo-risk/references/finding-schema.md").read_text(encoding="utf-8")
    return json.loads(re.search(r"```json\n(.*?)\n```", contract, re.S).group(1))


class HandoffTestCase(unittest.TestCase):
    """A valid lite run, and configs that do not depend on this machine's home directory."""

    def setUp(self):
        """Create the run."""
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.home = Path(temp_dir.name) / "home"
        self.configs = ConfigPaths(user=self.home / ".repo-risk" / "config.json")
        self.run_dir = Run.create(Path(temp_dir.name) / "run")
        self.run_dir.write("target.json", TARGET)
        self.run_dir.write("collect_status.json", LITE_STATUS)

    def validate(self, stage: Stage | None = None):
        """validate_run with the temporary configs."""
        return validate_run(self.run_dir, stage, self.configs, resource_config=RESOURCE_CONFIG)


class DataFileTests(HandoffTestCase):
    """Broken data files are quarantined; the run goes on."""

    def test_quarantine_is_idempotent(self):
        """Empty and unparseable files become invalid records once, originals kept byte for byte."""
        originals = {"intel.json": b"{}", "licenses.json": b"not json{"}
        for name, content in originals.items():
            self.run_dir.data_path(name).write_bytes(content)
        first = self.validate()
        self.assertFalse(first.stop, first.problems)
        self.assertEqual(first.stage, Stage.LITE)
        self.assertEqual(first.quarantined, ["intel.json", "licenses.json"])
        for name, content in originals.items():
            self.assertEqual((self.run_dir.data_dir / "invalid" / name).read_bytes(), content)
            self.assertTrue(is_invalid_record(self.run_dir.read(name)))
        second = self.validate()
        self.assertEqual(second.quarantined, [])
        self.assertEqual(second.unassessable, first.unassessable)
        self.assertFalse(second.ok)


class StopTests(HandoffTestCase):
    """What the run cannot go on without."""

    def assert_stops(self, stage: Stage | None, text: str) -> None:
        """The report stops the run and says why."""
        outcome = self.validate(stage)
        self.assertTrue(outcome.stop)
        self.assertIn(text, " ".join(outcome.problems))

    def test_missing_essential_files(self):
        """collect_status.json and target.json are required."""
        self.run_dir.data_path("target.json").unlink()
        self.assert_stops(Stage.LITE, "target.json is missing")
        self.run_dir.data_path("collect_status.json").unlink()
        self.assert_stops(None, "run collect.py first")

    def test_broken_collect_status(self):
        """An invalid collect_status.json stops the run."""
        self.run_dir.data_path("collect_status.json").write_text("[]", encoding="utf-8")
        self.assert_stops(Stage.SCORE, "collect_status.json failed validation")

    def test_stage_mismatch(self):
        """A stage that is not the collected mode would dispatch the wrong agents."""
        self.assert_stops(Stage.DEEP, "does not match the collected mode lite")

    def test_broken_user_config(self):
        """A typo in the user's config stops the run and names the key."""
        self.configs.user.parent.mkdir(parents=True)
        self.configs.user.write_text('{"mode": "Deep", "workdirr": "x"}', encoding="utf-8")
        problem = " ".join(check_configs(self.configs))
        for text in (str(self.configs.user), "/mode: enum", "workdirr", "fix or remove it"):
            self.assertIn(text, problem)
        self.assert_stops(Stage.LITE, "fix or remove it")


class CheckpointTests(HandoffTestCase):
    """The score stage lists findings the scorer would refuse."""

    def test_invalid_and_missing_checkpoints(self):
        """Bad files are listed with brief lines and left untouched."""
        example = contract_example()
        (self.run_dir.findings / "code_malware.json").write_text(json.dumps(example), encoding="utf-8")
        example["findings"][0]["severity"] = "High"
        bad = self.run_dir.findings / "advisories.json"
        bad.write_text(json.dumps(example), encoding="utf-8")
        (self.run_dir.findings / "reputation.json").write_text("no json here", encoding="utf-8")
        before = bad.read_bytes()
        outcome = self.validate(Stage.SCORE)
        self.assertFalse(outcome.stop, outcome.problems)
        self.assertEqual(sorted(outcome.invalid_checkpoints), ["advisories", "reputation"])
        self.assertEqual(outcome.invalid_checkpoints["reputation"], ["unreadable"])
        self.assertTrue(outcome.invalid_checkpoints["advisories"][0].startswith("/findings/0/severity: enum"))
        self.assertIn("stability", outcome.missing_checkpoints)
        self.assertNotIn("sbom", outcome.missing_checkpoints)
        self.assertEqual(bad.read_bytes(), before)


class ResourceHandoffTests(HandoffTestCase):
    """Third-party and generated files are checked at hand-off and never stop it."""

    def bad_diff(self) -> None:
        """A patch that is not UTF-8."""
        (self.run_dir.diffs / "abc.patch").write_bytes(b"\xff")

    def test_reported_without_stopping(self):
        """An invalid resource is summarised; stop and ok are as without it."""
        clean = self.validate(Stage.LITE)
        self.bad_diff()
        outcome = self.validate(Stage.LITE)
        self.assertEqual((outcome.stop, outcome.ok), (False, clean.ok))
        resources = outcome.to_json()["resources"]
        self.assertGreaterEqual(resources["invalid"], 1)
        self.assertEqual([item["key"] for item in resources["invalid_resources"]], ["commit_diff"])

    def test_not_run_when_stopped(self):
        """No agent will read a stopped run, so no report is written."""
        self.run_dir.data_path("collect_status.json").unlink()
        self.assertIsNone(self.validate(Stage.LITE).resources)
        self.assertFalse(self.run_dir.data_path("resource_validation.json").exists())

    def test_failing_checks_do_not_stop(self):
        """A crash in the resource checks is reported by type only and removes any earlier report."""
        self.validate(Stage.LITE)
        with mock.patch("repo_risk.resources.report.ValidationContext.build", side_effect=OSError("secret text")):
            outcome = self.validate(Stage.LITE)
        self.assertEqual((outcome.stop, outcome.ok), (False, True))
        self.assertEqual(outcome.resources["error"], "resource validation failed: OSError")
        self.assertNotIn("secret", json.dumps(outcome.to_json()))
        self.assertFalse(self.run_dir.data_path("resource_validation.json").exists())


class CommandLineTests(HandoffTestCase):
    """scripts/validate.py under `python -I`, with an empty home directory."""

    def run_script(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        """Run validate.py."""
        return subprocess.run(
            [sys.executable, "-I", str(PLUGIN_ROOT / "scripts" / "validate.py"), *arguments],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            env=os.environ | {"HOME": str(self.home), "USERPROFILE": str(self.home)},
        )

    def test_resources_do_not_change_the_exit_code(self):
        """A bad resource leaves the exit code at 0 and shows in the printed summary."""
        clean = self.run_script(str(self.run_dir.root), "--stage", "lite")
        (self.run_dir.diffs / "abc.patch").write_bytes(b"\xff")
        bad = self.run_script(str(self.run_dir.root), "--stage", "lite")
        self.assertEqual((clean.returncode, bad.returncode), (0, 0), bad.stderr)
        self.assertEqual(json.loads(bad.stdout)["resources"]["invalid"], 1)

    def test_exit_codes(self):
        """--help works; a good run exits 0 with a JSON report, a stopped one exits 1."""
        helped = self.run_script("--help")
        self.assertEqual(helped.returncode, 0, helped.stderr)
        self.assertIn("--stage", helped.stdout)
        passed = self.run_script(str(self.run_dir.root), "--stage", "lite")
        self.assertEqual(passed.returncode, 0, passed.stderr)
        self.assertEqual(json.loads(passed.stdout)["stage"], "lite")
        stopped = self.run_script(str(self.run_dir.root), "--stage", "deep")
        self.assertEqual(stopped.returncode, 1, stopped.stderr)
        self.assertIn("stop=True", stopped.stderr)
        self.assertEqual(self.run_script(str(self.run_dir.root / "nowhere")).returncode, 1)


class SkillWiringTests(unittest.TestCase):
    """The skill validates before the agents and before scoring."""

    def test_skill_runs_validate(self):
        """Both calls are there, in order."""
        skill = (PLUGIN_ROOT / "skills/repo-risk/SKILL.md").read_text(encoding="utf-8")
        self.assertLess(skill.index('validate.py" "<RUN>" --stage <mode>'), skill.index("## Step 3"))
        self.assertLess(skill.index('validate.py" "<RUN>" --stage score'), skill.index('score.py" "<RUN>"'))


if __name__ == "__main__":
    unittest.main()
