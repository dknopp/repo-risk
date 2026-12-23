"""The health, reputation and contributors checks: their logic, Tools, schemas, registry entries and wrappers."""

from __future__ import annotations

import copy
import datetime as dt
import os
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "scripts"))
import contributors  # noqa: E402
import health  # noqa: E402
import reputation  # noqa: E402
from project_fixture import build_project_run, fixture_config, make_urlopen  # noqa: E402

from repo_risk.checks import PENDING_REVIEW, REGISTRY, Check, pending_review, run_check  # noqa: E402
from repo_risk.core import Run  # noqa: E402
from repo_risk.core.validation import validate  # noqa: E402
from repo_risk.project.contributors import cli as contributors_cli  # noqa: E402
from repo_risk.project.contributors import profiles  # noqa: E402
from repo_risk.project.health import activity, github  # noqa: E402
from repo_risk.project.health import cli as health_cli  # noqa: E402
from repo_risk.project.health.constants import FS  # noqa: E402
from repo_risk.project.reputation import cli as reputation_cli  # noqa: E402
from repo_risk.project.reputation.constants import CONCERN_TERMS, ISSUE_TERM_GROUPS  # noqa: E402
from repo_risk.tools import SELF_DEFINED_TOOL, Mode, SelfDefinedTool  # noqa: E402

PROJECT_CHECKS = (Check.HEALTH, Check.REPUTATION, Check.CONTRIBUTORS)


class FixtureRunCase(unittest.TestCase):
    """A fresh fixture run directory, with HTTP served by the fixture and no GitHub token."""

    def setUp(self):
        """Build the run directory and patch the network."""
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.root = Path(temp_dir.name)
        build_project_run(self.root)
        self.run_dir = Run.create(self.root)
        for patcher in (
            mock.patch("urllib.request.urlopen", make_urlopen()),
            mock.patch("repo_risk.core.http.github_token", return_value=None),
            mock.patch.dict(os.environ),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        os.environ.pop("BRAVE_API_KEY", None)

    def check(self, check: Check, config: dict | None = None) -> dict:
        """Run a check and return the file it wrote, which must validate."""
        run_check(check, self.run_dir, config=config or fixture_config())
        report = self.run_dir.read(f"{check}.json")
        self.assertEqual([issue.line() for issue in validate(report, f"data/{check}.schema.json").issues], [])
        self.assertEqual(report["check"], check.value)
        self.assertEqual(report["tool"], SELF_DEFINED_TOOL)
        self.assertEqual(report["normalized_findings"], [])
        return report

    def run_cli(self, main, config: dict | None = None) -> None:
        """Run a collector's command line on the fixture run, ignoring the developer's own configuration."""
        with (
            mock.patch("repo_risk.checks.load_config", return_value=config or fixture_config()),
            mock.patch.object(sys, "argv", ["collector.py", str(self.root)]),
        ):
            main()


class HealthActivityTests(unittest.TestCase):
    """The commit-activity logic."""

    def test_bus_factor(self):
        """The fewest authors covering the share."""
        counts = Counter({"aaa": 5, "bbb": 3, "ccc": 2})
        self.assertEqual(activity.bus_factor(counts), 1)
        self.assertEqual(activity.bus_factor(Counter()), 0)
        self.assertEqual(activity.bus_factor(counts, share=0.8), 2)

    def test_xz_precondition(self):
        """A dominant maintainer plus a fast-rising newcomer triggers; without the newcomer it does not."""
        now = dt.datetime.now(dt.UTC)
        first = (now - dt.timedelta(days=100)).isoformat()
        names = {"top@example.com": "Top", "new@example.org": "New"}
        windows = {
            "last_6m": Counter({"top@example.com": 6, "new@example.org": 4}),
            "last_12m": Counter({"top@example.com": 20}),
            "prev_12m": Counter({"top@example.com": 50}),
            "last_24m": Counter({"top@example.com": 70, "new@example.org": 4}),
        }
        result = activity._xz_precondition(windows, names, {"new@example.org": first}, now)
        self.assertTrue(result["triggered"])
        self.assertTrue(result["components"]["top_maintainer_activity_declined"])
        risers = result["components"]["fast_rising_newcomers"]
        self.assertEqual([riser["email_domain"] for riser in risers], ["example.org"])
        self.assertFalse(activity._xz_precondition(windows, names, {}, now)["triggered"])
        empty = {name: Counter() for name in windows}
        self.assertEqual(activity._xz_precondition(empty, {}, {}, now), {"triggered": False, "components": {}})

    def test_activity(self):
        """Commit counts and months from git log output."""
        now = dt.datetime.now(dt.UTC)
        recent, older = now - dt.timedelta(days=10), now - dt.timedelta(days=400)
        log_text = "\n".join(
            [
                FS.join(("a@example.com", "Ann", recent.isoformat())),
                FS.join(("a@example.com", "Ann", older.isoformat())),
                "malformed line",
            ]
        )
        first_text = FS.join(("a@example.com", older.isoformat()))
        with mock.patch("repo_risk.project.health.activity.git", side_effect=[log_text, first_text]):
            result = activity.activity(mock.Mock(), "main")
        self.assertEqual(result["commits_last_12m"], 1)
        self.assertEqual(result["commits_prev_12m"], 1)
        self.assertEqual(set(result["commits_by_month_36m"]), {recent.strftime("%Y-%m"), older.strftime("%Y-%m")})
        self.assertEqual(result["bus_factor_12m"], 1)


class HealthCheckTests(FixtureRunCase):
    """The health check on the fixture."""

    def test_report(self):
        """The payload keys carry the fixture's facts."""
        report = self.check(Check.HEALTH)
        self.assertEqual((report["status"], report["errors"]), ("ok", []))
        self.assertEqual(report["scorecard"]["score"], 6.5)
        self.assertEqual(report["scorecard"]["source"], "https://api.scorecard.dev")
        community = report["community_profile"]
        self.assertTrue(community["has_code_of_conduct"])
        self.assertFalse(community["has_contributing"])
        self.assertTrue(community["has_security_policy"])
        self.assertFalse(community["has_funding_file"])
        self.assertEqual(report["contributors_sampled"], 2)
        self.assertEqual(report["issues"]["recent_closed_prs"], 1)
        self.assertEqual(report["issues"]["recent_closed_issues"], 1)
        self.assertEqual(report["issues"]["median_days_to_close_recent_issues"], 10)
        self.assertEqual(report["releases"]["count_sampled"], 3)
        self.assertIsNone(report["activity"])
        self.assertIsNone(report["end_of_life"])

    def test_all_apis_failing(self):
        """Failures are recorded in errors and the file still validates."""
        with mock.patch("urllib.request.urlopen", make_urlopen(fail_all=True)):
            report = self.check(Check.HEALTH)
        self.assertEqual(report["status"], "ok")
        self.assertIn("Scorecard API: no result (project may not be in the weekly scan set)", report["errors"])
        self.assertIsNone(report["scorecard"])

    def test_end_of_life_list_of_names(self):
        """endoflife.date's product list, returned for a repo named "all", stays valid."""
        with mock.patch("repo_risk.project.health.tool.end_of_life", return_value=["alpine", "debian"]):
            self.assertEqual(self.check(Check.HEALTH)["end_of_life"], ["alpine", "debian"])

    def test_log_line(self):
        """The command line logs today's message."""
        with self.assertLogs("repo-risk", "INFO") as logs:
            self.run_cli(health_cli.main)
        self.assertIn("INFO:repo-risk:health: scorecard=6.5, bus_factor_12m=None", logs.output)


class ReputationCheckTests(FixtureRunCase):
    """The reputation check on the fixture."""

    def test_report(self):
        """Hits are deduplicated and tagged with where they came from."""
        report = self.check(Check.REPUTATION)
        self.assertEqual(report["status"], "ok")
        self.assertEqual(sorted(hit["id"] for hit in report["hacker_news"]), ["1", "2"])
        self.assertEqual([item["site"] for item in report["stack_exchange"]], ["stackoverflow", "security"])
        self.assertEqual([issue["matched"] for issue in report["github_issues"]], [ISSUE_TERM_GROUPS[0]])
        self.assertEqual(report["brave"], [])
        self.assertEqual(report["concern_terms"], CONCERN_TERMS)

    def test_brave(self):
        """With a key there is one result per query, Reddit included unless turned off."""
        os.environ["BRAVE_API_KEY"] = "dummy"
        report = self.check(Check.REPUTATION)
        self.assertEqual(len(report["brave"]), 3)
        self.assertTrue(all(result["query"] for result in report["brave"]))
        config = fixture_config()
        config["reputation"]["reddit_via_web_search"] = False
        self.assertEqual(len(self.check(Check.REPUTATION, config)["brave"]), 2)

    def test_disabled(self):
        """A disabled check writes only enabled: false, with status disabled, and logs nothing."""
        config = fixture_config()
        config["reputation"]["enabled"] = False
        report = self.check(Check.REPUTATION, config)
        self.assertEqual(report["status"], "disabled")
        self.assertIs(report["enabled"], False)
        self.assertNotIn("hacker_news", report)
        self.assertEqual(report["errors"], [])
        with self.assertNoLogs("repo-risk", "INFO"):
            self.run_cli(reputation_cli.main, config)


class ContributorsCheckTests(FixtureRunCase):
    """The contributors check on the fixture, after the health check."""

    def test_profiles(self):
        """Flagged authors come first, failed lookups are errors, and account facts become flags."""
        self.check(Check.HEALTH)
        report = self.check(Check.CONTRIBUTORS)
        self.assertEqual(report["status"], "ok")
        self.assertEqual([row["login"] for row in report["profiles"]], ["bob", "alice"])
        self.assertEqual(report["candidates_considered"], 3)
        bob, alice = report["profiles"]
        self.assertFalse(bob["account_exists"])
        self.assertEqual(bob["flags"], ["account no longer exists (deleted or suspended)"])
        self.assertEqual(
            alice["relationship"], sorted(["recent author", "top all-time contributor", "listed in governance file"])
        )
        self.assertEqual(alice["governance_files"], [".github/CODEOWNERS"])
        self.assertEqual(alice["account_age_days_at_first_contribution"], 30)
        self.assertEqual(len(alice["flags"]), 2)
        self.assertTrue(alice["has_public_signing_keys"])
        self.assertEqual(alice["recent_event_share_in_this_repo"], 0.67)
        self.assertEqual(alice["recent_other_repos"], ["alice/other"])
        self.assertEqual(alice["owned_non_fork_repos_sampled"], 1)
        self.assertTrue(alice["created_release_tags"])
        self.assertEqual(len(report["errors"]), 1)
        self.assertTrue(report["errors"][0].startswith("user carol: "))

    def test_log_line(self):
        """The command line logs today's message."""
        with self.assertLogs("repo-risk", "INFO") as logs:
            self.run_cli(contributors_cli.main)
        self.assertIn("INFO:repo-risk:contributors: 2 profiles, 2 with flags", logs.output)


class ProjectRegistryTests(unittest.TestCase):
    """The three checks are registered self-defined lite checks, pending review."""

    def test_registered(self):
        """Each has a schema and no invented decision."""
        for check in PROJECT_CHECKS:
            with self.subTest(check=str(check)):
                tool = REGISTRY[check]
                self.assertIsInstance(tool, SelfDefinedTool)
                self.assertEqual((tool.name, tool.mode), (check.value, Mode.LITE))
                self.assertIsNone(tool.decision)
                self.assertIsNone(tool.license)
                self.assertIn(check, PENDING_REVIEW)
                self.assertIn(check, pending_review())
                self.assertTrue((ROOT / "schemas" / "data" / f"{check}.schema.json").is_file())


class ProjectSchemaTests(FixtureRunCase):
    """Broken files do not validate."""

    def test_broken_samples(self):
        """A wrong type, an unknown key and a missing login are reported, and the write is quarantined."""
        health_report = self.check(Check.HEALTH)
        reputation_report = self.check(Check.REPUTATION)
        contributors_report = self.check(Check.CONTRIBUTORS)
        nameless = copy.deepcopy(contributors_report)
        del nameless["profiles"][0]["login"]
        samples = {
            "health": health_report | {"contributors_sampled": "x"},
            "reputation": reputation_report | {"surprise": 1},
            "contributors": nameless,
        }
        for name, sample in samples.items():
            with self.subTest(name):
                self.assertTrue(validate(sample, f"data/{name}.schema.json").issues)
        self.run_dir.write("health.json", samples["health"])
        self.assertEqual(self.run_dir.read("health.json")["status"], "invalid")


class ProjectWrapperTests(unittest.TestCase):
    """The scripts/ entry points keep their command line and the names they exported."""

    def test_help(self):
        """--help shows the usage and the docstring."""
        first_lines = {
            "health": "Checkpoint E data: project stability and governance.",
            "reputation": "Checkpoint F data: online reports and discussion",
            "contributors": "Checkpoint G data: contributor and maintainer governance signals",
        }
        for name, first_line in first_lines.items():
            with self.subTest(name):
                completed = subprocess.run(
                    [sys.executable, "-I", str(ROOT / "scripts" / f"{name}.py"), "--help"],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertIn(f"usage: {name}.py", completed.stdout)
                self.assertIn("run_dir", completed.stdout)
                self.assertIn(first_line, " ".join(completed.stdout.split()))

    def test_reexports(self):
        """The wrappers hand out the package's objects."""
        self.assertIs(health.bus_factor, activity.bus_factor)
        self.assertIs(health.scorecard, github.scorecard)
        self.assertIs(reputation.main, reputation_cli.main)
        self.assertIs(contributors.governance_mentions, profiles.governance_mentions)


if __name__ == "__main__":
    unittest.main()
