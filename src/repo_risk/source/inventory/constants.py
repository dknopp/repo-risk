"""Pattern tables and limits of the inventory check."""

from __future__ import annotations

import re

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

MAX_TOP_EXTENSIONS = 25
MAX_LARGE = 100
MAX_MINIFIED = 100
# characters of a matched line a lead quotes
MATCH_CHARS = 160
# files of these types are listed when they have very long lines and are not already minified
MINIFIED_EXT = (".js", ".mjs", ".cjs", ".ts", ".py")
NOTES = "Leads are regex heuristics for reviewers. A lead is not a finding."
NO_SOURCE_TREE = "no source tree"
