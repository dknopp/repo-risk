"""Unit tests for deep mode that need no container engine. The live isolation proof is
`python -I scripts/sandbox.py doctor`, which needs Podman or Docker."""
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import common  # noqa: E402
import deep_scan  # noqa: E402
import resolve  # noqa: E402
import sandbox  # noqa: E402
import score  # noqa: E402


def load_proxy(allow):
    spec = importlib.util.spec_from_file_location("egress_proxy", os.path.join(ROOT, "container", "egress_proxy.py"))
    mod = importlib.util.module_from_spec(spec)
    argv = sys.argv
    sys.argv = ["egress_proxy.py", allow]
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.argv = argv
    return mod


class ProxyAllowlistTests(unittest.TestCase):
    def test_exact_and_suffix(self):
        p = load_proxy("registry.npmjs.org,.pythonhosted.org")
        self.assertTrue(p.allowed("registry.npmjs.org"))
        self.assertTrue(p.allowed("REGISTRY.npmjs.org."))
        self.assertTrue(p.allowed("files.pythonhosted.org"))
        self.assertTrue(p.allowed("pythonhosted.org"))
        self.assertFalse(p.allowed("registry.npmjs.org.evil.com"))
        self.assertFalse(p.allowed("evilregistry.npmjs.org"))
        self.assertFalse(p.allowed("evilpythonhosted.org"))
        self.assertFalse(p.allowed("example.com"))


class FakeSandbox(sandbox.Sandbox):
    def __init__(self, run):
        super().__init__(run, {"deep": {"cache_dir": os.path.join(run.root, "cache")}},
                         {"ok": True, "engine": "podman", "path": "podman", "version": "test"})


class SandboxPathTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.run = common.Run(os.path.join(self.tmp, "run")).ensure()
        self.sb = FakeSandbox(self.run)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_refuses_paths_outside_run(self):
        self.sb._check_host_path(self.run.src if os.path.isdir(self.run.src) else self.run.data)
        with self.assertRaises(sandbox.SandboxError):
            self.sb._check_host_path(os.path.expanduser("~"))
        with self.assertRaises(sandbox.SandboxError):
            self.sb._check_host_path(os.path.join(self.run.root, "..", "elsewhere"))

    def test_refuses_foreign_volumes(self):
        with self.assertRaises(sandbox.SandboxError):
            self.sb.run_tool("x", "python", ["true"], mounts=[("vol:somebody-elses-volume", "/x", "ro")])

    def test_no_hardening_bypass_parameters(self):
        import inspect
        params = set(inspect.signature(sandbox.Sandbox.run_tool).parameters)
        for forbidden in ("privileged", "cap_add", "security_opt", "host_network", "extra_args"):
            self.assertNotIn(forbidden, params)


class ResolveHelperTests(unittest.TestCase):
    def test_lock_above(self):
        files = {"package-lock.json", "packages/a/package.json"}
        self.assertTrue(resolve._has_lock_above(files, "packages/a", resolve.NPM_LOCKS))
        self.assertFalse(resolve._has_lock_above({"x/package.json"}, "x", resolve.NPM_LOCKS))

    def test_npm_signature_summary(self):
        s = resolve._summarise_npm_signatures({"invalid": [{"name": "a", "version": "1", "code": "EINTEGRITY"}], "missing": []})
        self.assertEqual(s["invalid_signatures"][0]["name"], "a")
        self.assertEqual(resolve._summarise_npm_signatures({"error": {"code": "E"}})["status"], "error")


class SummariserTests(unittest.TestCase):
    def test_grype_marks_dev_only(self):
        data = {"matches": [
            {"vulnerability": {"id": "GHSA-1", "severity": "High", "fix": {"versions": ["2.0"], "state": "fixed"}},
             "artifact": {"name": "a", "version": "1.0", "type": "npm", "locations": [{"path": "/x"}]}},
            {"vulnerability": {"id": "GHSA-2", "severity": "Critical"}, "artifact": {"name": "b", "version": "1.0"}}]}
        out = deep_scan._grype(data, {("a", "1.0"): True, ("b", "1.0"): False})
        self.assertEqual(out["match_count"], 2)
        self.assertEqual(out["runtime_match_count"], 1)
        self.assertEqual(out["matches"][0]["package"], "b")

    def test_malcontent_diff_skips_unchanged_capabilities(self):
        data = {"Diff": {"Added": {"/cur/x.js": {"Path": "/cur/x.js", "RiskLevel": "HIGH", "Behaviors": [
            {"ID": "net/http/post", "RiskLevel": "HIGH", "Description": "posts data"}]}},
            "Modified": {"/cur ∴ /cur/a.js": {"Path": "/cur/a.js", "RiskLevel": "MEDIUM", "PreviousRiskLevel": "MEDIUM"}}}}
        out = deep_scan._maldiff(data)
        self.assertEqual(len(out["added"]), 1)
        self.assertEqual(out["modified"], [])
        self.assertEqual(out["new_behaviors"], [{"id": "net/http/post", "risk": "HIGH"}])

    def test_guarddog_verify_list(self):
        data = [{"dependency": "x", "version": "1", "result": {"issues": 1, "results": {"typosquatting": "close to y", "other": None},
                                                                 "errors": {"dns_rule": "no dns"}}},
                {"dependency": "z", "version": "2", "result": {"issues": 0, "results": {}}}]
        out = deep_scan._gd(data)
        self.assertEqual(out["dependencies_checked"], 2)
        self.assertEqual(out["dependencies_with_hits"][0]["rules_hit"], {"typosquatting": "close to y"})
        self.assertEqual(out["rules_that_could_not_run"], {"dns_rule": 1})

    def test_govulncheck_reachability(self):
        stream = json.dumps({"osv": {"id": "GO-1", "summary": "bad"}}) + "\n" + \
            json.dumps({"finding": {"osv": "GO-1", "trace": [{"package": "p", "function": "F"}]}}) + "\n" + \
            json.dumps({"finding": {"osv": "GO-2", "trace": [{"module": "m"}]}})
        out = deep_scan._govuln(stream)
        self.assertEqual(out["reachable"][0]["id"], "GO-1")
        self.assertEqual(out["imported_or_required_but_not_called"], ["GO-2"])


class ScoreDeepTests(unittest.TestCase):
    def test_deep_checkpoints_optional_in_lite(self):
        tmp = tempfile.mkdtemp()
        try:
            run = common.Run(tmp).ensure()
            common.write_json(run.data_path("collect_status.json"), {"mode": {"mode": "lite"}})
            _, problems = score.load_findings(run)
            self.assertFalse(any(p.startswith(("sbom", "release_diff")) for p in problems))
            common.write_json(run.data_path("collect_status.json"), {"mode": {"mode": "deep"}})
            _, problems = score.load_findings(run)
            self.assertTrue(any(p.startswith("sbom") for p in problems))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class WhoisLaneTests(unittest.TestCase):
    def test_whois_host_names(self):
        p = load_proxy("registry.npmjs.org")
        for ok in ("whois.iana.org", "WHOIS.verisign-grs.com.", "whois.nic.io", "whois.markmonitor.com",
                   "ccwhois.verisign-grs.com", "grs-whois.hichina.com", "notwhois.com"):
            self.assertTrue(p.whois_host_ok(ok), ok)
        for bad in ("whois", "evil.com", "1.2.3.4", "whois..com", "whois.-a.com",
                    "whois.evil.com:43", "whois.a_b.com", "", "w" * 300,
                    "evil.whois.com", "whois", "whoisx", "-whois.com"):
            self.assertFalse(p.whois_host_ok(bad), bad)

    def test_socks_refusals(self):
        import asyncio
        p = load_proxy("registry.npmjs.org")
        d = tempfile.mkdtemp()
        p.LOG = os.path.join(d, "egress.jsonl")

        async def ask(req: bytes) -> bytes:
            server = await asyncio.start_server(p.handle_socks, "127.0.0.1", 0)
            port = server.sockets[0].getsockname()[1]
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"\x05\x01\x00")
            await w.drain()
            self.assertEqual(await r.readexactly(2), b"\x05\x00")
            w.write(req)
            await w.drain()
            rep = await r.readexactly(10)
            w.close()
            server.close()
            await server.wait_closed()
            return rep

        def dom(host: str, port: int, cmd: int = 1) -> bytes:
            return bytes([5, cmd, 0, 3, len(host)]) + host.encode() + port.to_bytes(2, "big")

        try:
            ip_req = bytes([5, 1, 0, 1, 8, 8, 8, 8]) + (43).to_bytes(2, "big")
            self.assertEqual(asyncio.run(ask(ip_req))[1], 2)                     # IP literal
            self.assertEqual(asyncio.run(ask(dom("whois.iana.org", 443)))[1], 2)  # wrong port
            self.assertEqual(asyncio.run(ask(dom("evil.com", 43)))[1], 2)         # not whois.*
            self.assertEqual(asyncio.run(ask(dom("whois.iana.org", 43, cmd=3)))[1], 7)  # UDP ASSOCIATE
            with open(p.LOG, encoding="utf-8") as f:
                reasons = [json.loads(x)["reason"] for x in f]
            self.assertEqual(len(reasons), 4)
            log = sandbox.read_egress_log(p.LOG)
            self.assertEqual(len(log["denied"]), 4)
            self.assertTrue(all(x["lane"] == "whois" for x in log["denied"]))
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_egress_log_whois_summary(self):
        d = tempfile.mkdtemp()
        try:
            path = os.path.join(d, "egress.jsonl")
            with open(path, "w", encoding="utf-8") as f:
                for e in ({"action": "allowed", "lane": "whois", "host": "whois.iana.org"},
                          {"action": "allowed", "lane": "whois", "host": "whois.iana.org", "capped": "up"},
                          {"action": "allowed", "host": "registry.npmjs.org", "bytes_down": 10}):
                    f.write(json.dumps(e) + "\n")
            log = sandbox.read_egress_log(path)
            self.assertEqual(log["whois_lane"], {"connections": 2, "hosts": {"whois.iana.org": 2}, "capped": 1})
            self.assertEqual(list(log["allowed_hosts"]), ["registry.npmjs.org"])
        finally:
            shutil.rmtree(d, ignore_errors=True)


class WheelMetaTests(unittest.TestCase):
    def test_only_safe_dist_info_is_extracted(self):
        import zipfile
        spec = importlib.util.spec_from_file_location("wheel_meta", os.path.join(ROOT, "container", "inner", "wheel_meta.py"))
        wm = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(wm)
        d = tempfile.mkdtemp()
        try:
            src, out = os.path.join(d, "wheels"), os.path.join(d, "out")
            os.makedirs(src)
            with zipfile.ZipFile(os.path.join(src, "demo-1.0-py3-none-any.whl"), "w") as z:
                z.writestr("demo-1.0.dist-info/METADATA", "Name: demo\nVersion: 1.0\n")
                z.writestr("demo-1.0.dist-info/licenses/LICENSE", "MIT")
                z.writestr("demo/__init__.py", "import os\n")
                z.writestr("demo-1.0.dist-info/../../escape.txt", "x")
                z.writestr("demo-1.0.dist-info/a\\..\\b", "x")
                z.writestr("demo-1.0.dist-info/BIG", "x" * (wm.MAX_MEMBER + 1))
            with open(os.path.join(src, "broken-1.0-py3-none-any.whl"), "wb") as f:
                f.write(b"not a zip")
            stats = wm.main(src, out)
            got = sorted(os.path.relpath(os.path.join(r, n), out).replace(os.sep, "/")
                         for r, _, fs in os.walk(out) for n in fs)
            self.assertEqual(got, ["demo-1.0.dist-info/METADATA", "demo-1.0.dist-info/licenses/LICENSE"])
            self.assertFalse(os.path.exists(os.path.join(d, "escape.txt")))
            self.assertEqual((stats["wheels"], stats["dist_info_dirs"], stats["files"]), (2, 1, 2))
            self.assertEqual(sorted(s["reason"].split(":")[0] for s in stats["skipped"]),
                             ["too large", "unreadable", "unsafe name", "unsafe name"])
        finally:
            shutil.rmtree(d, ignore_errors=True)


class ImageTagTests(unittest.TestCase):
    def test_build_tag_follows_inputs(self):
        d = tempfile.mkdtemp()
        old = sandbox.CONTAINER_DIR
        try:
            with open(os.path.join(d, "Containerfile.x"), "w", encoding="utf-8") as f:
                f.write("FROM scratch\nCOPY a.lock b.lock /tmp/\nCOPY --from=builder /x /x\n")
            for n in ("a.lock", "b.lock"):
                with open(os.path.join(d, n), "w", encoding="utf-8") as f:
                    f.write(n)
            sandbox.CONTAINER_DIR = d
            first = sandbox.build_inputs_digest("Containerfile.x")
            self.assertEqual(first, sandbox.build_inputs_digest("Containerfile.x"))
            with open(os.path.join(d, "b.lock"), "a", encoding="utf-8") as f:
                f.write("pysocks==1.7.1\n")
            self.assertNotEqual(first, sandbox.build_inputs_digest("Containerfile.x"))
        finally:
            sandbox.CONTAINER_DIR = old
            shutil.rmtree(d, ignore_errors=True)
        self.assertRegex(sandbox._images()["tools"]["tag"], r"^localhost/repo-risk-tools:[0-9.]+-[0-9a-f]{12}$")


class ConfigTests(unittest.TestCase):
    def test_mode_env_override(self):
        old = os.environ.get("REPO_RISK_MODE")
        os.environ["REPO_RISK_MODE"] = "lite"
        try:
            self.assertEqual(common.load_config()["mode"], "lite")
        finally:
            if old is None:
                del os.environ["REPO_RISK_MODE"]
            else:
                os.environ["REPO_RISK_MODE"] = old

    def test_images_are_pinned(self):
        with open(os.path.join(ROOT, "container", "images.json"), encoding="utf-8") as f:
            imgs = {k: v for k, v in json.load(f).items() if not k.startswith("_")}
        for k, v in imgs.items():
            if "ref" in v:
                self.assertRegex(v["ref"], r"@sha256:[0-9a-f]{64}$", k)
        for name in ("Containerfile.tools", "Containerfile.go"):
            with open(os.path.join(ROOT, "container", name), encoding="utf-8") as f:
                text = f.read()
            self.assertRegex(text, r"FROM [^\n]+@sha256:[0-9a-f]{64}")


if __name__ == "__main__":
    unittest.main()
