"""Unit tests for deep mode that need no container engine. The live isolation proof is
`python -I scripts/sandbox.py doctor`, which needs Podman or Docker."""

import asyncio
import importlib.util
import inspect
import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "scripts"))

import common  # noqa: E402

from repo_risk.deep.resolve import constants as resolve_constants  # noqa: E402
from repo_risk.deep.resolve import consumers, resolver  # noqa: E402
from repo_risk.deep.sandbox import egress as egress_module  # noqa: E402
from repo_risk.deep.sandbox import engine as engine_module  # noqa: E402
from repo_risk.deep.sandbox import images as images_module  # noqa: E402
from repo_risk.deep.sandbox import runner as runner_module  # noqa: E402
from repo_risk.deep.scan import summaries  # noqa: E402
from repo_risk.pipeline.score import load_findings  # noqa: E402


def load_proxy(allow):
    """Load container/egress_proxy.py as a module, configured with the given allowlist."""
    spec = importlib.util.spec_from_file_location("egress_proxy", ROOT / "container" / "egress_proxy.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.configure([allow])
    return module


class ProxyAllowlistTests(unittest.TestCase):
    """The egress proxy's host allowlist."""

    def test_exact_and_suffix(self):
        """Exact entries and dot-prefixed suffix entries match; look-alikes do not."""
        proxy = load_proxy("registry.npmjs.org,.pythonhosted.org")
        self.assertTrue(proxy.allowed("registry.npmjs.org"))
        self.assertTrue(proxy.allowed("REGISTRY.npmjs.org."))
        self.assertTrue(proxy.allowed("files.pythonhosted.org"))
        self.assertTrue(proxy.allowed("pythonhosted.org"))
        self.assertFalse(proxy.allowed("registry.npmjs.org.evil.com"))
        self.assertFalse(proxy.allowed("evilregistry.npmjs.org"))
        self.assertFalse(proxy.allowed("evilpythonhosted.org"))
        self.assertFalse(proxy.allowed("example.com"))


class FakeSandbox(runner_module.Sandbox):
    """A Sandbox with a fixed engine, so no container engine is needed."""

    def __init__(self, run):
        super().__init__(
            run,
            {"deep": {"cache_dir": str(Path(run.root) / "cache")}},
            {"ok": True, "engine": "podman", "path": "podman", "version": "test"},
        )


class SandboxPathTests(unittest.TestCase):
    """The sandbox mounts only paths inside the run directory."""

    def setUp(self):
        """Create a temporary run directory."""
        self.temp_dir = Path(tempfile.mkdtemp())
        self.run = common.Run.create(self.temp_dir / "run")
        self.sandbox = FakeSandbox(self.run)

    def tearDown(self):
        """Remove the temporary run directory."""
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_refuses_paths_outside_run(self):
        """Host paths outside the run directory are refused."""
        self.sandbox._check_host_path(self.run.src if Path(self.run.src).is_dir() else self.run.data_dir)
        with self.assertRaises(engine_module.SandboxError):
            self.sandbox._check_host_path(Path.home())
        with self.assertRaises(engine_module.SandboxError):
            self.sandbox._check_host_path(Path(self.run.root) / ".." / "elsewhere")

    def test_refuses_foreign_volumes(self):
        """Volumes that are not this run's own are refused."""
        with self.assertRaises(engine_module.SandboxError):
            self.sandbox.run_tool("x", "python", ["true"], mounts=[("vol:somebody-elses-volume", "/x", "ro")])

    def test_no_hardening_bypass_parameters(self):
        """run_tool offers no parameter that weakens the container hardening."""
        params = set(inspect.signature(runner_module.Sandbox.run_tool).parameters)
        for forbidden in ("privileged", "cap_add", "security_opt", "host_network", "extra_args"):
            self.assertNotIn(forbidden, params)


class ResolveHelperTests(unittest.TestCase):
    """Helpers of the deep-mode resolver."""

    def test_lock_above(self):
        """A lockfile in a parent directory is found."""
        files = {"package-lock.json", "packages/a/package.json"}
        self.assertTrue(resolver._has_lock_above(files, "packages/a", resolve_constants.NPM_LOCKS))
        self.assertFalse(resolver._has_lock_above({"x/package.json"}, "x", resolve_constants.NPM_LOCKS))

    def test_npm_signature_summary(self):
        """npm audit signatures output is summarised."""
        summary = consumers.summarise_npm_signatures(
            {"invalid": [{"name": "a", "version": "1", "code": "EINTEGRITY"}], "missing": []}
        )
        self.assertEqual(summary["invalid_signatures"][0]["name"], "a")
        self.assertEqual(consumers.summarise_npm_signatures({"error": {"code": "E"}})["status"], "error")


class SummariserTests(unittest.TestCase):
    """Deep-mode scanner output summaries."""

    def test_grype_marks_dev_only(self):
        """Grype matches on dev-only packages are marked as such."""
        report = {
            "matches": [
                {
                    "vulnerability": {
                        "id": "GHSA-1",
                        "severity": "High",
                        "fix": {"versions": ["2.0"], "state": "fixed"},
                    },
                    "artifact": {"name": "a", "version": "1.0", "type": "npm", "locations": [{"path": "/x"}]},
                },
                {
                    "vulnerability": {"id": "GHSA-2", "severity": "Critical"},
                    "artifact": {"name": "b", "version": "1.0"},
                },
            ]
        }
        out = summaries.summarise_grype(report, {("a", "1.0"): True, ("b", "1.0"): False})
        self.assertEqual(out["match_count"], 2)
        self.assertEqual(out["runtime_match_count"], 1)
        self.assertEqual(out["matches"][0]["package"], "b")

    def test_malcontent_diff_skips_unchanged_capabilities(self):
        """The release diff keeps only changed capabilities."""
        report = {
            "Diff": {
                "Added": {
                    "/cur/x.js": {
                        "Path": "/cur/x.js",
                        "RiskLevel": "HIGH",
                        "Behaviors": [{"ID": "net/http/post", "RiskLevel": "HIGH", "Description": "posts data"}],
                    }
                },
                "Modified": {
                    "/cur ∴ /cur/a.js": {"Path": "/cur/a.js", "RiskLevel": "MEDIUM", "PreviousRiskLevel": "MEDIUM"}
                },
            }
        }
        out = summaries.summarise_malcontent_diff(report)
        self.assertEqual(len(out["added"]), 1)
        self.assertEqual(out["modified"], [])
        self.assertEqual(out["new_behaviors"], [{"id": "net/http/post", "risk": "HIGH"}])

    def test_guarddog_verify_list(self):
        """GuardDog verify output in list form is summarised."""
        report = [
            {
                "dependency": "x",
                "version": "1",
                "result": {
                    "issues": 1,
                    "results": {"typosquatting": "close to y", "other": None},
                    "errors": {"dns_rule": "no dns"},
                },
            },
            {"dependency": "z", "version": "2", "result": {"issues": 0, "results": {}}},
        ]
        out = summaries.summarise_guarddog(report)
        self.assertEqual(out["dependencies_checked"], 2)
        self.assertEqual(out["dependencies_with_hits"][0]["rules_hit"], {"typosquatting": "close to y"})
        self.assertEqual(out["rules_that_could_not_run"], {"dns_rule": 1})

    def test_govulncheck_reachability(self):
        """govulncheck findings are split by reachability."""
        stream = (
            json.dumps({"osv": {"id": "GO-1", "summary": "bad"}})
            + "\n"
            + json.dumps({"finding": {"osv": "GO-1", "trace": [{"package": "p", "function": "F"}]}})
            + "\n"
            + json.dumps({"finding": {"osv": "GO-2", "trace": [{"module": "m"}]}})
        )
        out = summaries.summarise_govulncheck(stream)
        self.assertEqual(out["reachable"][0]["id"], "GO-1")
        self.assertEqual(out["imported_or_required_but_not_called"], ["GO-2"])


class ScoreDeepTests(unittest.TestCase):
    """Deep-mode checkpoints in scoring."""

    def test_deep_checkpoints_optional_in_lite(self):
        """Deep checkpoints are required in deep mode only."""
        temp_dir = tempfile.mkdtemp()
        try:
            run = common.Run.create(temp_dir)
            common.write_json(run.data_path("collect_status.json"), {"mode": {"mode": "lite"}})
            _, problems = load_findings(run)
            self.assertFalse(any(problem.startswith(("sbom", "release_diff")) for problem in problems))
            common.write_json(run.data_path("collect_status.json"), {"mode": {"mode": "deep"}})
            _, problems = load_findings(run)
            self.assertTrue(any(problem.startswith("sbom") for problem in problems))
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)


class WhoisLaneTests(unittest.TestCase):
    """The egress proxy's WHOIS lane."""

    def test_whois_host_names(self):
        """Only WHOIS server names pass, never IPs or other hosts."""
        proxy = load_proxy("registry.npmjs.org")
        for good in (
            "whois.iana.org",
            "WHOIS.verisign-grs.com.",
            "whois.nic.io",
            "whois.markmonitor.com",
            "ccwhois.verisign-grs.com",
            "grs-whois.hichina.com",
            "notwhois.com",
        ):
            self.assertTrue(proxy.whois_host_ok(good), good)
        for bad in (
            "whois",
            "evil.com",
            "1.2.3.4",
            "whois..com",
            "whois.-a.com",
            "whois.evil.com:43",
            "whois.a_b.com",
            "",
            "w" * 300,
            "evil.whois.com",
            "whois",
            "whoisx",
            "-whois.com",
        ):
            self.assertFalse(proxy.whois_host_ok(bad), bad)

    def test_socks_refusals(self):
        """Refused SOCKS requests get the right reply code and are logged."""
        proxy = load_proxy("registry.npmjs.org")
        temp_dir = Path(tempfile.mkdtemp())
        proxy.LOG = str(temp_dir / "egress.jsonl")

        async def ask(request: bytes) -> bytes:
            server = await asyncio.start_server(proxy.handle_socks, "127.0.0.1", 0)
            port = server.sockets[0].getsockname()[1]
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            self.assertEqual(await reader.readexactly(2), b"\x05\x00")
            writer.write(request)
            await writer.drain()
            reply = await reader.readexactly(10)
            writer.close()
            server.close()
            await server.wait_closed()
            return reply

        def domain_request(host: str, port: int, command: int = 1) -> bytes:
            return bytes([5, command, 0, 3, len(host)]) + host.encode() + port.to_bytes(2, "big")

        try:
            ip_request = bytes([5, 1, 0, 1, 8, 8, 8, 8]) + (43).to_bytes(2, "big")
            self.assertEqual(asyncio.run(ask(ip_request))[1], 2)  # IP literal
            self.assertEqual(asyncio.run(ask(domain_request("whois.iana.org", 443)))[1], 2)  # wrong port
            self.assertEqual(asyncio.run(ask(domain_request("evil.com", 43)))[1], 2)  # not whois.*
            self.assertEqual(asyncio.run(ask(domain_request("whois.iana.org", 43, command=3)))[1], 7)  # UDP ASSOCIATE
            lines = Path(proxy.LOG).read_text(encoding="utf-8").splitlines()
            reasons = [json.loads(line)["reason"] for line in lines]
            self.assertEqual(len(reasons), 4)
            egress = egress_module.read_egress_log(proxy.LOG)
            self.assertEqual(len(egress["denied"]), 4)
            self.assertTrue(all(entry["lane"] == "whois" for entry in egress["denied"]))
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_egress_log_whois_summary(self):
        """The egress log summary counts the WHOIS lane separately."""
        temp_dir = Path(tempfile.mkdtemp())
        try:
            path = temp_dir / "egress.jsonl"
            entries = (
                {"action": "allowed", "lane": "whois", "host": "whois.iana.org"},
                {"action": "allowed", "lane": "whois", "host": "whois.iana.org", "capped": "up"},
                {"action": "allowed", "host": "registry.npmjs.org", "bytes_down": 10},
            )
            path.write_text("".join(json.dumps(entry) + "\n" for entry in entries), encoding="utf-8")
            egress = egress_module.read_egress_log(path)
            self.assertEqual(egress["whois_lane"], {"connections": 2, "hosts": {"whois.iana.org": 2}, "capped": 1})
            self.assertEqual(list(egress["allowed_hosts"]), ["registry.npmjs.org"])
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)


class WheelMetaTests(unittest.TestCase):
    """wheel_meta.py extracts only safe dist-info metadata."""

    def test_only_safe_dist_info_is_extracted(self):
        """Code, unsafe names and oversized members are not extracted."""
        spec = importlib.util.spec_from_file_location("wheel_meta", ROOT / "container" / "inner" / "wheel_meta.py")
        wheel_meta = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(wheel_meta)
        temp_dir = Path(tempfile.mkdtemp())
        try:
            src, out = temp_dir / "wheels", temp_dir / "out"
            src.mkdir()
            with zipfile.ZipFile(src / "demo-1.0-py3-none-any.whl", "w") as wheel:
                wheel.writestr("demo-1.0.dist-info/METADATA", "Name: demo\nVersion: 1.0\n")
                wheel.writestr("demo-1.0.dist-info/licenses/LICENSE", "MIT")
                wheel.writestr("demo/__init__.py", "import os\n")
                wheel.writestr("demo-1.0.dist-info/../../escape.txt", "x")
                wheel.writestr("demo-1.0.dist-info/a\\..\\b", "x")
                wheel.writestr("demo-1.0.dist-info/BIG", "x" * (wheel_meta.MAX_MEMBER + 1))
            (src / "broken-1.0-py3-none-any.whl").write_bytes(b"not a zip")
            stats = wheel_meta.main(str(src), str(out))
            extracted = sorted(path.relative_to(out).as_posix() for path in out.rglob("*") if path.is_file())
            self.assertEqual(extracted, ["demo-1.0.dist-info/METADATA", "demo-1.0.dist-info/licenses/LICENSE"])
            self.assertFalse((temp_dir / "escape.txt").exists())
            self.assertEqual((stats["wheels"], stats["dist_info_dirs"], stats["files"]), (2, 1, 2))
            self.assertEqual(
                sorted(skipped["reason"].split(":")[0] for skipped in stats["skipped"]),
                ["too large", "unreadable", "unsafe name", "unsafe name"],
            )
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)


class ImageTagTests(unittest.TestCase):
    """Sandbox image tags."""

    def test_build_tag_follows_inputs(self):
        """The image tag changes when the build inputs change."""
        temp_dir = Path(tempfile.mkdtemp())
        original = images_module.CONTAINER_DIR
        try:
            (temp_dir / "Containerfile.x").write_text(
                "FROM scratch\nCOPY a.lock b.lock /tmp/\nCOPY --from=builder /x /x\n", encoding="utf-8"
            )
            for name in ("a.lock", "b.lock"):
                (temp_dir / name).write_text(name, encoding="utf-8")
            images_module.CONTAINER_DIR = temp_dir
            first = images_module.build_inputs_digest("Containerfile.x")
            self.assertEqual(first, images_module.build_inputs_digest("Containerfile.x"))
            with (temp_dir / "b.lock").open("a", encoding="utf-8") as handle:
                handle.write("pysocks==1.7.1\n")
            self.assertNotEqual(first, images_module.build_inputs_digest("Containerfile.x"))
        finally:
            images_module.CONTAINER_DIR = original
            shutil.rmtree(temp_dir, ignore_errors=True)
        self.assertRegex(
            images_module.load_images()["tools"]["tag"], r"^localhost/repo-risk-tools:[0-9.]+-[0-9a-f]{12}$"
        )


class ConfigTests(unittest.TestCase):
    """Configuration loading."""

    def test_mode_env_override(self):
        """REPO_RISK_MODE overrides the configured mode."""
        original = os.environ.get("REPO_RISK_MODE")
        os.environ["REPO_RISK_MODE"] = "lite"
        try:
            self.assertEqual(common.load_config()["mode"], "lite")
        finally:
            if original is None:
                del os.environ["REPO_RISK_MODE"]
            else:
                os.environ["REPO_RISK_MODE"] = original

    def test_images_are_pinned(self):
        """Every image reference and Containerfile base image is pinned by digest."""
        images_file = ROOT / "container" / "images.json"
        images = {
            key: image
            for key, image in json.loads(images_file.read_text(encoding="utf-8")).items()
            if not key.startswith("_")
        }
        for key, image in images.items():
            if "ref" in image:
                self.assertRegex(image["ref"], r"@sha256:[0-9a-f]{64}$", key)
        for name in ("Containerfile.tools", "Containerfile.go"):
            text = (ROOT / "container" / name).read_text(encoding="utf-8")
            self.assertRegex(text, r"FROM [^\n]+@sha256:[0-9a-f]{64}")


if __name__ == "__main__":
    unittest.main()
