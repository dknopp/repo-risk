"""Fixed settings of the deep-mode analyze tier, and the pinned programs it runs in the sandbox."""

from __future__ import annotations

from repo_risk.tools import ContainerImage, License

FULL_CLONE = "/home/scanner/full.git"
GIT_CLONE_ARGS = [
    "git",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "protocol.allow=never",
    "-c",
    "protocol.https.allow=always",
    "-c",
    "transfer.fsckObjects=true",
    "-c",
    "credential.helper=",
    "clone",
    "--bare",
    "--quiet",
    "--no-recurse-submodules",
]
LEAKS_REPORT_ARGS = [
    "--report-format",
    "json",
    "--report-path",
    "/dev/stdout",
    "--redact",
    "--no-banner",
    "--exit-code",
    "0",
    "--ignore-gitleaks-allow",
    "--log-level",
    "error",
]
SYFT_ENV = {"SYFT_CHECK_FOR_APP_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false"}
GO_ENV = {
    "GOTOOLCHAIN": "local",
    "GOFLAGS": "-mod=readonly",
    "GOPROXY": "off",
    "CGO_ENABLED": "0",
    "GOMODCACHE": "/home/scanner/gomod",
    "GOCACHE": "/tmp/gocache",
    "GOPATH": "/tmp/go",
    "GOVCS": "*:off",
}
# A release pair needs both the previous and the current artifact
RELEASE_PAIR = ("prev", "cur")
TEST_GLOBS = [
    "test",
    "tests",
    "__tests__",
    "fixtures",
    "fixture",
    "testdata",
    "examples",
    "example",
    "node_modules",
    "vendor",
]
EXECUTABLE_KINDS = ("ELF executable", "PE/Windows executable", "Mach-O")
MAX_CAPA_BYTES = 60 << 20
OPENGREP_LANGUAGES = {
    ".js": ["javascript"],
    ".mjs": ["javascript"],
    ".cjs": ["javascript"],
    ".ts": ["typescript", "javascript"],
    ".tsx": ["typescript"],
    ".py": ["python"],
    ".go": ["go"],
    ".java": ["java"],
    ".kt": ["kotlin"],
    ".rb": ["ruby"],
    ".php": ["php"],
    ".c": ["c"],
    ".cpp": ["c"],
    ".rs": ["rust"],
    ".cs": ["csharp"],
    ".scala": ["scala"],
    ".sh": ["bash"],
    ".swift": ["swift"],
}
# malcontent risk scores: 2 = medium, 3 = high or critical
MEDIUM_RISK_SCORE = 2
HIGH_RISK_SCORE = 3
GRYPE_SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Negligible": 4, "Unknown": 5}
LEAK_FIELDS = ("RuleID", "File", "StartLine", "Commit", "Date", "Author", "Description", "Entropy")

NOTES = (
    "Every tool ran in a fresh read-only, capability-free container as an unprivileged "
    "user; network was off unless the tool needed its own data, and then limited to "
    "an allowlist. Project suppression files and inline ignore comments were disabled."
)

# The programs, pinned by container/ (Containerfile ARGs, hash-locked requirements or the image digest).
# git is apt-installed in the tools image, so its pin is the image's own.
GIT = ContainerImage("git", "tools", License.GPL_2_0_ONLY)
BETTERLEAKS = ContainerImage("betterleaks", "tools", License.MIT, version_arg="BETTERLEAKS_VERSION")
SYFT = ContainerImage("syft", "tools", License.APACHE_2_0, version_arg="SYFT_VERSION")
GRYPE = ContainerImage("grype", "tools", License.APACHE_2_0, version_arg="GRYPE_VERSION")
GOVULNCHECK = ContainerImage("govulncheck", "go", License.BSD_3_CLAUSE, version_arg="GOVULNCHECK_VERSION")
MALCONTENT = ContainerImage("malcontent", "malcontent", License.APACHE_2_0)
CAPA = ContainerImage("capa", "tools", License.APACHE_2_0, version_arg="CAPA_VERSION")
GUARDDOG = ContainerImage("guarddog", "tools", License.APACHE_2_0, lock="guarddog.lock")
ZIZMOR = ContainerImage("zizmor", "tools", License.MIT, version_arg="ZIZMOR_VERSION")
POUTINE = ContainerImage("poutine", "tools", License.APACHE_2_0, version_arg="POUTINE_VERSION")
OPENGREP = ContainerImage("opengrep", "tools", License.LGPL_2_1_ONLY, version_arg="OPENGREP_VERSION")
SCANCODE = ContainerImage("scancode", "tools", License.APACHE_2_0, version_arg="SCANCODE_VERSION")
SCC = ContainerImage("scc", "tools", License.MIT, version_arg="SCC_VERSION")
