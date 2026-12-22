"""Deterministic inventory of the extracted source tree.

Produces leads (file + line + pattern) for the code-malware and forensics checkpoints.
These are heuristics, not verdicts: a subagent must read the cited lines and judge.

Usage: python -I inventory.py <run_dir>
"""

from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import is_binary_bytes, log, long_path, main_guard, read_text, run_from_argv, walk_files  # noqa: E402

MAX_LIST = 300

AGENT_FILES = re.compile(
    r"(^|/)(CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|\.clinerules|copilot-instructions\.md|"
    r"\.mcp\.json|mcp\.json|SKILL\.md|\.claude/.*|\.cursor/.*|\.codex/.*|\.gemini/.*"
    r"|\.vscode/(tasks|settings|launch)\.json)$",
    re.I,
)

BUILD_FILES = re.compile(
    r"(^|/)(setup\.py|setup\.cfg|pyproject\.toml|build\.rs|binding\.gyp|Makefile(\.am|\.in)?|configure(\.ac|\.in)?|"
    r"CMakeLists\.txt|.*\.cmake|.*\.m4|meson\.build|BUILD(\.bazel)?|WORKSPACE|.*\.bzl|Dockerfile.*|"
    r"\.gitattributes|\.gitmodules|\.npmrc|\.yarnrc(\.yml)?|\.pypirc|pip\.conf|\.pre-commit-config\.yaml|"
    r"\.devcontainer/.*|Rakefile|.*\.gemspec|build\.gradle(\.kts)?|settings\.gradle(\.kts)?|pom\.xml|"
    r"conanfile\.py|vcpkg\.json|go\.mod|Cargo\.toml|package\.json)$",
    re.I,
)

TEST_DIR = re.compile(r"(^|/)(tests?|testdata|test_data|fixtures?|__fixtures__|spec|samples?|examples?)/", re.I)

BIN_EXT = {
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".node",
    ".pyc",
    ".pyo",
    ".class",
    ".jar",
    ".wasm",
    ".o",
    ".a",
    ".lib",
    ".bin",
    ".dat",
    ".xz",
    ".lzma",
    ".gz",
    ".bz2",
    ".zst",
    ".zip",
    ".7z",
    ".tar",
    ".rar",
    ".whl",
    ".egg",
}

MAGIC = [
    (b"\x7fELF", "ELF executable"),
    (b"MZ", "PE/Windows executable"),
    (b"\xcf\xfa\xed\xfe", "Mach-O"),
    (b"\xfe\xed\xfa\xcf", "Mach-O"),
    (b"\xca\xfe\xba\xbe", "Mach-O fat / Java class"),
    (b"\x00asm", "WebAssembly"),
    (b"\xfd7zXZ\x00", "xz archive"),
    (b"PK\x03\x04", "zip archive"),
    (b"\x1f\x8b", "gzip"),
]

HIDDEN_UNICODE = re.compile("[\u202a-\u202e\u2066-\u2069\u200b-\u200d\u2060\u2062-\u2064\u00ad\U000e0000-\U000e007f]")

# (id, description, regex). Kept intentionally generic and public-knowledge based.
PATTERNS = [
    (
        "decode_exec",
        "decoded data passed to an evaluator",
        r"(eval|exec|Function|compile)\s*\(\s*[^)]{0,80}(b64decode|base64|atob|fromCharCode|decompress|unhexlify|Buffer\.from\([^)]*['\"](base64|hex)['\"])",
    ),
    (
        "dynamic_eval",
        "dynamic code evaluation",
        r"\b(eval\s*\(|new\s+Function\s*\(|exec\s*\(\s*compile|__import__\s*\(\s*['\"](base64|zlib|marshal)|marshal\.loads|pickle\.loads)",
    ),
    (
        "shell_download_exec",
        "download piped to a shell or interpreter",
        r"(curl|wget|iwr|Invoke-WebRequest)[^\n|;]{0,200}\|\s*(sh|bash|zsh|python\d?|node|iex|powershell)\b|IEX\s*\(\s*New-Object\s+Net\.WebClient",
    ),
    (
        "encoded_powershell",
        "encoded PowerShell command",
        r"powershell(\.exe)?\s+[^\n]{0,40}-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{40,}",
    ),
    ("obfuscator_js", "javascript-obfuscator style identifiers", r"\b_0x[0-9a-f]{4,6}\b"),
    ("long_base64", "long base64-like literal", r"['\"][A-Za-z0-9+/]{400,}={0,2}['\"]"),
    ("long_hex", "long hex/escaped byte literal", r"(\\x[0-9a-fA-F]{2}){120,}|['\"][0-9a-fA-F]{600,}['\"]"),
    (
        "exfil_endpoint",
        "known paste/webhook/tunnel endpoint",
        (
            r"(discord(app)?\.com/api/webhooks|webhook\.site|pipedream\.net|requestbin|hookbin|ngrok(-free)?\.(io|app)|"
            r"transfer\.sh|pastebin\.com/raw|api\.telegram\.org/bot|oast\.(fun|me|pro|live|site|online)|interact\.sh|burpcollaborator|"
            r"trycloudflare\.com|serveo\.net|localtunnel\.me|githubusercontent\.com/[^\s'\"]+/raw/[^\s'\"]+\.(sh|ps1|exe))"
        ),
    ),
    (
        "credential_paths",
        "reads credential or secret stores",
        (
            r"(\.ssh/(id_|known_hosts|authorized_keys)|\.aws/credentials|\.npmrc|\.pypirc|\.netrc|\.docker/config\.json|\.kube/config|"
            r"\.git-credentials|gcloud/credentials|\.config/gh/hosts|Login Data|Local State|Cookies\.binarycookies"
            r"|keychain|"
            r"wallet\.dat|\.ethereum/keystore|Exodus|Metamask|solana/id\.json)"
        ),
    ),
    (
        "env_harvest",
        "bulk environment harvesting",
        r"(JSON\.stringify\(\s*process\.env\s*\)|dict\(\s*os\.environ\s*\)|os\.environ\.copy\(\)|Object\.(keys|entries)\(\s*process\.env\s*\)|printenv|Get-ChildItem\s+env:)",
    ),
    (
        "process_spawn",
        "spawns processes",
        r"\b(child_process|execSync|spawnSync|subprocess\.(Popen|run|call|check_output)|os\.system|os\.popen|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|std::process::Command|exec\.Command)\b",
    ),
    (
        "persistence",
        "persistence / startup modification",
        r"(crontab\s+-|/etc/cron|systemctl\s+enable|LaunchAgents|LaunchDaemons|CurrentVersion\\\\Run|schtasks\s+/create|\.bashrc|\.zshrc|\.profile|Startup\\\\)",
    ),
    (
        "anti_analysis",
        "sandbox / CI / debugger evasion checks",
        r"(process\.env\.CI\b|os\.environ\.get\(['\"]CI['\"]\)|IsDebuggerPresent|VBOX|VirtualBox|vmware|sandbox|/proc/self/status|TracerPid)",
    ),
    (
        "ai_agent_abuse",
        "invokes AI agent CLIs or bypass flags",
        r"(--dangerously-skip-permissions|--yolo|--trust-all-tools|claude\s+-p|gemini\s+-p|codex\s+exec|q\s+chat\s+--trust)",
    ),
    ("crypto_mining", "cryptominer indicators", r"(stratum\+tcp://|xmrig|cryptonight|coinhive|minexmr|nicehash)"),
    (
        "install_time_network",
        "network access in a setup/install script",
        r"(urllib\.request|requests\.(get|post)|http\.request|https\.get|fetch\(|axios\.|net\.connect|socket\.connect)",
    ),
]
COMPILED = [(pattern_id, description, re.compile(pattern, re.I)) for pattern_id, description, pattern in PATTERNS]
LONG_LINE = 1000
# lines longer than this are scanned only up to it
SCAN_LINE_LIMIT = 5000
LARGE_FILE = 1 << 20
MAX_SCANNED_FILE = 8 << 20
NOISY_PATTERNS = {"process_spawn", "dynamic_eval", "anti_analysis", "install_time_network"}
NOISY_CAP, LEAD_CAP = 40, 150
INSTALL_SCRIPT_FILES = re.compile(
    r"(^|/)(setup\.py|build\.rs|binding\.gyp|install\.(js|sh|ps1|py)|postinstall\.(js|sh)|preinstall\.(js|sh)"
    r"|conanfile\.py)$",
    re.I,
)

TEXT_EXT_SKIP = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".pdf",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".eot",
    ".mp4",
    ".mp3",
    ".svgz",
}


def scan_text(rel: str, text: str, leads: list, hidden: list) -> int:
    """Add pattern leads and hidden-Unicode lines of one file; return its number of very long lines."""
    lines = text.splitlines()
    long_lines = sum(1 for line in lines if len(line) > LONG_LINE)
    for number, line in enumerate(lines, 1):
        if HIDDEN_UNICODE.search(line):
            chars = sorted({f"U+{ord(char):04X}" for char in HIDDEN_UNICODE.findall(line)})
            hidden.append({"path": rel, "line": number, "chars": chars})
        scanned = line[:SCAN_LINE_LIMIT]
        for pattern_id, description, pattern in COMPILED:
            if pattern_id == "install_time_network" and not INSTALL_SCRIPT_FILES.search(rel):
                continue
            match = pattern.search(scanned)
            if match:
                leads.append(
                    {
                        "pattern": pattern_id,
                        "description": description,
                        "path": rel,
                        "line": number,
                        "match": match.group(0)[:160],
                    }
                )
    return long_lines


class _Tree:
    """What the walk over the source tree found."""

    def __init__(self) -> None:
        self.ext_counts: Counter = Counter()
        self.total_bytes = 0
        self.files = 0
        self.binaries: list = []
        self.large: list = []
        self.agent_files: list = []
        self.build_files: list = []
        self.minified: list = []
        self.leads: list = []
        self.hidden: list = []

    def add(self, src: Path, rel: str) -> None:
        """Inventory one file."""
        full = src / rel
        try:
            size = Path(long_path(full)).stat().st_size
        except OSError:
            return
        self.files += 1
        self.total_bytes += size
        ext = PurePosixPath(rel).suffix.lower()
        self.ext_counts[ext or "(none)"] += 1
        if AGENT_FILES.search(rel):
            self.agent_files.append(rel)
        if BUILD_FILES.search(rel):
            self.build_files.append(rel)
        if size > LARGE_FILE:
            self.large.append({"path": rel, "bytes": size})
        with Path(long_path(full)).open("rb") as source_file:
            head = source_file.read(8192)
        kind = next((name for magic, name in MAGIC if head.startswith(magic)), None)
        if kind or ext in BIN_EXT or is_binary_bytes(head):
            if ext not in TEXT_EXT_SKIP or kind:
                self.binaries.append(
                    {
                        "path": rel,
                        "bytes": size,
                        "kind": kind or ("binary" if ext not in BIN_EXT else ext),
                        "in_test_or_fixture_dir": bool(TEST_DIR.search(rel)),
                    }
                )
            return
        if ext in TEXT_EXT_SKIP or size > MAX_SCANNED_FILE:
            return
        long_lines = scan_text(rel, read_text(full), self.leads, self.hidden)
        if (
            long_lines
            and ext in (".js", ".mjs", ".cjs", ".ts", ".py")
            and "/dist/" not in f"/{rel}"
            and ".min." not in rel
        ):
            self.minified.append({"path": rel, "long_lines": long_lines})

    def kept_leads(self) -> list:
        """Every high-signal lead; noisy ones capped per pattern."""
        kept, per_pattern = [], Counter()
        for lead in self.leads:
            cap = NOISY_CAP if lead["pattern"] in NOISY_PATTERNS else LEAD_CAP
            if per_pattern[lead["pattern"]] < cap:
                kept.append(lead)
                per_pattern[lead["pattern"]] += 1
        return kept


@main_guard
def main() -> None:
    """Inventory the extracted source tree and write data/inventory.json."""
    run = run_from_argv(__doc__)
    if not Path(run.src).is_dir():
        run.write("inventory.json", {"ok": False, "error": "no source tree"})
        return
    tree = _Tree()
    for rel in walk_files(run.src):
        tree.add(Path(run.src), rel)
    binaries = tree.binaries
    inventory = {
        "ok": True,
        "files": tree.files,
        "bytes": tree.total_bytes,
        "top_extensions": tree.ext_counts.most_common(25),
        "agent_instruction_files": tree.agent_files[:MAX_LIST],
        "build_and_config_files": tree.build_files[:MAX_LIST],
        "binary_files": binaries[:MAX_LIST],
        "binary_files_in_test_dirs": [binary for binary in binaries if binary["in_test_or_fixture_dir"]][:MAX_LIST],
        "large_files": sorted(tree.large, key=lambda entry: -entry["bytes"])[:100],
        "unminified_long_line_files": tree.minified[:100],
        "hidden_unicode": tree.hidden[:MAX_LIST],
        "pattern_counts": dict(Counter(lead["pattern"] for lead in tree.leads)),
        "leads": tree.kept_leads(),
        "notes": "Leads are regex heuristics for reviewers. A lead is not a finding.",
    }
    run.write("inventory.json", inventory)
    log(
        f"inventory: {tree.files} files, {len(binaries)} binary, {len(tree.leads)} leads, "
        f"{len(tree.hidden)} hidden-unicode lines"
    )


if __name__ == "__main__":
    main()
