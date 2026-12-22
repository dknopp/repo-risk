"""Tests for the pinned host-tool installer: manifest rules, hash checks and tamper detection."""

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))

import host_tools  # noqa: E402

PLATFORMS = {"windows-amd64", "windows-arm64", "linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64"}
GOOD = b"pretend binary"


def fake_manifest(payload: bytes = GOOD, url: str = "https://github.com/o/r/releases/download/v1/tool") -> dict:
    """A one-tool manifest pinned to payload for this machine's platform."""
    entry = {"url": url, "sha256": hashlib.sha256(payload).hexdigest(), "size": len(payload)}
    return {"tool": {"version": "1.0", "platforms": {host_tools.platform_key(): entry}}}


def serving(payload: bytes):
    """A stand-in for common.download that writes payload instead of fetching."""

    def fake_download(_url: str, dest: Path, max_bytes: int) -> Path:
        Path(dest).write_bytes(payload[:max_bytes])
        return Path(dest)

    return mock.patch.object(host_tools, "download", side_effect=fake_download)


class ManifestTests(unittest.TestCase):
    """The shipped manifest and the rules it must follow."""

    def test_shipped_manifest_is_valid_and_covers_every_platform(self):
        """Every pinned tool has a checked entry for Linux, Windows and macOS on x64 and ARM."""
        tools = host_tools.load_manifest()
        self.assertIn("osv-scanner", tools)
        for name, tool in tools.items():
            self.assertEqual(set(tool["platforms"]), PLATFORMS, name)

    def test_rejects_non_github_or_plain_http_urls(self):
        """Downloads may only come from https://github.com/."""
        for url in ("http://github.com/x", "https://evil.example/x", "https://github.com.evil.example/x"):
            with self.subTest(url=url):
                self._expect_invalid(fake_manifest(url=url))

    def test_rejects_malformed_hash(self):
        """A hash that is not 64 lowercase hex characters is refused."""
        manifest = fake_manifest()
        next(iter(manifest["tool"]["platforms"].values()))["sha256"] = "ABC"
        self._expect_invalid(manifest)

    def _expect_invalid(self, tools: dict) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "host-tools.json"
            path.write_text(json.dumps({"tools": tools}))
            with self.assertRaises(host_tools.ToolError):
                host_tools.load_manifest(path)


class InstallTests(unittest.TestCase):
    """Installing, verifying and re-verifying a tool."""

    def setUp(self):
        """Install into a temporary tools folder."""
        self.temp_dir = tempfile.TemporaryDirectory()
        patcher = mock.patch.dict(os.environ, {"REPO_RISK_TOOLS_DIR": self.temp_dir.name})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.temp_dir.cleanup)
        self.pinned = host_tools.asset("tool", fake_manifest())

    def test_installs_only_a_matching_download(self):
        """A download with the pinned hash is installed and verifies."""
        with serving(GOOD):
            path = self.pinned.install()
        self.assertEqual(path.read_bytes(), GOOD)
        self.assertTrue(self.pinned.is_verified())

    def test_wrong_hash_is_refused_and_leaves_nothing(self):
        """A download with the wrong content is deleted and never installed."""
        with serving(b"tampered binary"), self.assertRaises(host_tools.ToolError):
            self.pinned.install()
        self.assertEqual([path for path in Path(self.temp_dir.name).rglob("*") if path.is_file()], [])
        self.assertFalse(self.pinned.path.exists())

    def test_binary_modified_after_install_is_reinstalled(self):
        """ensure() re-checks the hash and replaces a binary that changed since install."""
        with serving(GOOD):
            self.pinned.install()
        self.pinned.path.write_bytes(b"swapped after install")
        with (
            serving(GOOD) as download,
            mock.patch.object(host_tools, "asset", return_value=self.pinned),
        ):
            path = host_tools.ensure("tool")
        download.assert_called_once()
        self.assertEqual(path.read_bytes(), GOOD)

    def test_verified_binary_is_not_downloaded_again(self):
        """An intact install is used as is."""
        with serving(GOOD):
            self.pinned.install()
        with serving(GOOD) as download, mock.patch.object(host_tools, "asset", return_value=self.pinned):
            host_tools.ensure("tool")
        download.assert_not_called()

    def test_unsupported_platform_is_an_error(self):
        """A platform with no pinned build makes the tool unavailable, not silently skipped."""
        manifest = fake_manifest()  # pinned for this machine only
        with (
            mock.patch.object(host_tools, "platform_key", return_value="plan9-mips"),
            self.assertRaises(host_tools.ToolError),
        ):
            host_tools.asset("tool", manifest)


if __name__ == "__main__":
    unittest.main()
