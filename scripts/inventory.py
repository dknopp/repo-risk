"""Deterministic inventory of the extracted source tree.

Produces leads (file + line + pattern) for the code-malware and forensics checkpoints.
These are heuristics, not verdicts: a subagent must read the cited lines and judge.

Usage: python -I inventory.py <run_dir>
"""
from __future__ import annotations

import json
import os
import re
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Run, is_binary_bytes, log, main_guard, read_text, run_from_argv, walk_files, _long  # noqa: E402

MAX_LIST = 300

AGENT_FILES = re.compile(
    r"(^|/)(CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|\.clinerules|copilot-instructions\.md|"
    r"\.mcp\.json|mcp\.json|SKILL\.md|\.claude/.*|\.cursor/.*|\.codex/.*|\.gemini/.*|\.vscode/(tasks|settings|launch)\.json)$",
    re.I)

BUILD_FILES = re.compile(
    r"(^|/)(setup\.py|setup\.cfg|pyproject\.toml|build\.rs|binding\.gyp|Makefile(\.am|\.in)?|configure(\.ac|\.in)?|"
    r"CMakeLists\.txt|.*\.cmake|.*\.m4|meson\.build|BUILD(\.bazel)?|WORKSPACE|.*\.bzl|Dockerfile.*|"
    r"\.gitattributes|\.gitmodules|\.npmrc|\.yarnrc(\.yml)?|\.pypirc|pip\.conf|\.pre-commit-config\.yaml|"
    r"\.devcontainer/.*|Rakefile|.*\.gemspec|build\.gradle(\.kts)?|settings\.gradle(\.kts)?|pom\.xml|"
    r"conanfile\.py|vcpkg\.json|go\.mod|Cargo\.toml|package\.json)$", re.I)

TEST_DIR = re.compile(r"(^|/)(tests?|testdata|test_data|fixtures?|__fixtures__|spec|samples?|examples?)/", re.I)

BIN_EXT = {".exe", ".dll", ".so", ".dylib", ".node", ".pyc", ".pyo", ".class", ".jar", ".wasm", ".o", ".a",
           ".lib", ".bin", ".dat", ".xz", ".lzma", ".gz", ".bz2", ".zst", ".zip", ".7z", ".tar", ".rar", ".whl", ".egg"}

MAGIC = [(b"\x7fELF", "ELF executable"), (b"MZ", "PE/Windows executable"), (b"\xcf\xfa\xed\xfe", "Mach-O"),
         (b"\xfe\xed\xfa\xcf", "Mach-O"), (b"\xca\xfe\xba\xbe", "Mach-O fat / Java class"), (b"\x00asm", "WebAssembly"),
         (b"\xfd7zXZ\x00", "xz archive"), (b"PK\x03\x04", "zip archive"), (b"\x1f\x8b", "gzip")]

HIDDEN_UNICODE = re.compile("[‪-‮⁦-⁩​-‍⁠⁢-⁤­\U000e0000-\U000e007f]")

# (id, description, regex). Kept intentionally generic and public-knowledge based.
PATTERNS = [
    ("decode_exec", "decoded data passed to an evaluator",
     r"(eval|exec|Function|compile)\s*\(\s*[^)]{0,80}(b64decode|base64|atob|fromCharCode|decompress|unhexlify|Buffer\.from\([^)]*['\"](base64|hex)['\"])"),
    ("dynamic_eval", "dynamic code evaluation", r"\b(eval\s*\(|new\s+Function\s*\(|exec\s*\(\s*compile|__import__\s*\(\s*['\"](base64|zlib|marshal)|marshal\.loads|pickle\.loads)"),
    ("shell_download_exec", "download piped to a shell or interpreter",
     r"(curl|wget|iwr|Invoke-WebRequest)[^\n|;]{0,200}\|\s*(sh|bash|zsh|python\d?|node|iex|powershell)\b|IEX\s*\(\s*New-Object\s+Net\.WebClient"),
    ("encoded_powershell", "encoded PowerShell command", r"powershell(\.exe)?\s+[^\n]{0,40}-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{40,}"),
    ("obfuscator_js", "javascript-obfuscator style identifiers", r"\b_0x[0-9a-f]{4,6}\b"),
    ("long_base64", "long base64-like literal", r"['\"][A-Za-z0-9+/]{400,}={0,2}['\"]"),
    ("long_hex", "long hex/escaped byte literal", r"(\\x[0-9a-fA-F]{2}){120,}|['\"][0-9a-fA-F]{600,}['\"]"),
    ("exfil_endpoint", "known paste/webhook/tunnel endpoint",
     r"(discord(app)?\.com/api/webhooks|webhook\.site|pipedream\.net|requestbin|hookbin|ngrok(-free)?\.(io|app)|"
     r"transfer\.sh|pastebin\.com/raw|api\.telegram\.org/bot|oast\.(fun|me|pro|live|site|online)|interact\.sh|burpcollaborator|"
     r"trycloudflare\.com|serveo\.net|localtunnel\.me|githubusercontent\.com/[^\s'\"]+/raw/[^\s'\"]+\.(sh|ps1|exe))"),
    ("credential_paths", "reads credential or secret stores",
     r"(\.ssh/(id_|known_hosts|authorized_keys)|\.aws/credentials|\.npmrc|\.pypirc|\.netrc|\.docker/config\.json|\.kube/config|"
     r"\.git-credentials|gcloud/credentials|\.config/gh/hosts|Login Data|Local State|Cookies\.binarycookies|keychain|"
     r"wallet\.dat|\.ethereum/keystore|Exodus|Metamask|solana/id\.json)"),
    ("env_harvest", "bulk environment harvesting",
     r"(JSON\.stringify\(\s*process\.env\s*\)|dict\(\s*os\.environ\s*\)|os\.environ\.copy\(\)|Object\.(keys|entries)\(\s*process\.env\s*\)|printenv|Get-ChildItem\s+env:)"),
    ("process_spawn", "spawns processes", r"\b(child_process|execSync|spawnSync|subprocess\.(Popen|run|call|check_output)|os\.system|os\.popen|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|std::process::Command|exec\.Command)\b"),
    ("persistence", "persistence / startup modification",
     r"(crontab\s+-|/etc/cron|systemctl\s+enable|LaunchAgents|LaunchDaemons|CurrentVersion\\\\Run|schtasks\s+/create|\.bashrc|\.zshrc|\.profile|Startup\\\\)"),
    ("anti_analysis", "sandbox / CI / debugger evasion checks",
     r"(process\.env\.CI\b|os\.environ\.get\(['\"]CI['\"]\)|IsDebuggerPresent|VBOX|VirtualBox|vmware|sandbox|/proc/self/status|TracerPid)"),
    ("ai_agent_abuse", "invokes AI agent CLIs or bypass flags",
     r"(--dangerously-skip-permissions|--yolo|--trust-all-tools|claude\s+-p|gemini\s+-p|codex\s+exec|q\s+chat\s+--trust)"),
    ("crypto_mining", "cryptominer indicators", r"(stratum\+tcp://|xmrig|cryptonight|coinhive|minexmr|nicehash)"),
    ("install_time_network", "network access in a setup/install script",
     r"(urllib\.request|requests\.(get|post)|http\.request|https\.get|fetch\(|axios\.|net\.connect|socket\.connect)"),
]
COMPILED = [(pid, desc, re.compile(rx, re.I)) for pid, desc, rx in PATTERNS]
INSTALL_SCRIPT_FILES = re.compile(r"(^|/)(setup\.py|build\.rs|binding\.gyp|install\.(js|sh|ps1|py)|postinstall\.(js|sh)|preinstall\.(js|sh)|conanfile\.py)$", re.I)

TEXT_EXT_SKIP = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".mp3", ".svgz"}


def scan_text(rel: str, text: str, leads: list, hidden: list) -> int:
    lines = text.splitlines()
    long_lines = sum(1 for ln in lines if len(ln) > 1000)
    for i, ln in enumerate(lines, 1):
        if HIDDEN_UNICODE.search(ln):
            chars = sorted({f"U+{ord(c):04X}" for c in HIDDEN_UNICODE.findall(ln)})
            hidden.append({"path": rel, "line": i, "chars": chars})
        if len(ln) > 5000:
            ln = ln[:5000]
        for pid, desc, rx in COMPILED:
            if pid == "install_time_network" and not INSTALL_SCRIPT_FILES.search(rel):
                continue
            m = rx.search(ln)
            if m:
                leads.append({"pattern": pid, "description": desc, "path": rel, "line": i,
                              "match": m.group(0)[:160]})
    return long_lines


@main_guard
def main() -> None:
    run = run_from_argv(__doc__)
    if not os.path.isdir(run.src):
        run.write("inventory.json", {"ok": False, "error": "no source tree"})
        return
    ext_counts: Counter = Counter()
    total_bytes = 0
    files = 0
    binaries, large, agent_files, build_files, minified, leads, hidden = [], [], [], [], [], [], []
    for rel in walk_files(run.src):
        full = os.path.join(run.src, rel)
        try:
            size = os.path.getsize(_long(full))
        except OSError:
            continue
        files += 1
        total_bytes += size
        ext = os.path.splitext(rel)[1].lower()
        ext_counts[ext or "(none)"] += 1
        if AGENT_FILES.search(rel):
            agent_files.append(rel)
        if BUILD_FILES.search(rel):
            build_files.append(rel)
        if size > 1 << 20:
            large.append({"path": rel, "bytes": size})
        with open(_long(full), "rb") as f:
            head = f.read(8192)
        kind = next((name for magic, name in MAGIC if head.startswith(magic)), None)
        if kind or ext in BIN_EXT or is_binary_bytes(head):
            if ext not in TEXT_EXT_SKIP or kind:
                binaries.append({"path": rel, "bytes": size, "kind": kind or ("binary" if ext not in BIN_EXT else ext),
                                 "in_test_or_fixture_dir": bool(TEST_DIR.search(rel))})
            continue
        if ext in TEXT_EXT_SKIP or size > 8 << 20:
            continue
        text = read_text(full)
        n_long = scan_text(rel, text, leads, hidden)
        if n_long and ext in (".js", ".mjs", ".cjs", ".ts", ".py") and "/dist/" not in f"/{rel}" and ".min." not in rel:
            minified.append({"path": rel, "long_lines": n_long})

    pattern_counts = Counter(l["pattern"] for l in leads)
    # keep every high-signal lead; cap noisy ones per pattern
    noisy = {"process_spawn", "dynamic_eval", "anti_analysis", "install_time_network"}
    kept, per = [], Counter()
    for l in leads:
        cap = 40 if l["pattern"] in noisy else 150
        if per[l["pattern"]] < cap:
            kept.append(l)
            per[l["pattern"]] += 1

    out = {
        "ok": True,
        "files": files, "bytes": total_bytes,
        "top_extensions": ext_counts.most_common(25),
        "agent_instruction_files": agent_files[:MAX_LIST],
        "build_and_config_files": build_files[:MAX_LIST],
        "binary_files": binaries[:MAX_LIST],
        "binary_files_in_test_dirs": [b for b in binaries if b["in_test_or_fixture_dir"]][:MAX_LIST],
        "large_files": sorted(large, key=lambda x: -x["bytes"])[:100],
        "unminified_long_line_files": minified[:100],
        "hidden_unicode": hidden[:MAX_LIST],
        "pattern_counts": dict(pattern_counts),
        "leads": kept,
        "notes": "Leads are regex heuristics for reviewers. A lead is not a finding.",
    }
    run.write("inventory.json", out)
    log(f"inventory: {files} files, {len(binaries)} binary, {len(leads)} leads, {len(hidden)} hidden-unicode lines")


if __name__ == "__main__":
    main()
