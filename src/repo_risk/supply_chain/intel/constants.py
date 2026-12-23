"""Constants of the intel check."""

from __future__ import annotations

OSV = "https://api.osv.dev/v1"
GHSA_ECO = {
    "npm": "npm",
    "PyPI": "pip",
    "crates.io": "rust",
    "Go": "go",
    "Maven": "maven",
    "NuGet": "nuget",
    "RubyGems": "rubygems",
    "Packagist": "composer",
    "Pub": "pub",
    "Hex": "erlang",
    "GitHub Actions": "actions",
}
PURL_TYPE = {
    "npm": "npm",
    "PyPI": "pypi",
    "crates.io": "cargo",
    "Go": "golang",
    "Maven": "maven",
    "NuGet": "nuget",
    "RubyGems": "gem",
    "Packagist": "composer",
}
OSV_BATCH, GHSA_AFFECTS_BATCH, EPSS_BATCH = 900, 40, 100
KEV_FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

CVSS_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0},
    "I": {"H": 0.56, "L": 0.22, "N": 0},
    "A": {"H": 0.56, "L": 0.22, "N": 0},
}
# severity label thresholds (CVSS qualitative scale)
CRITICAL_FROM, HIGH_FROM, MEDIUM_FROM = 9, 7, 4

EPSS_API = "https://api.first.org/data/v1/epss?cve="
SOCKET_API = "https://api.socket.dev/v0/purl?alerts=true"
SOCKET_MAX_COMPONENTS = 1000
NOTES = (
    "Severity from CVSS v3 vector when present, else the source database label. NVD enrichment is "
    "partial since Apr 2026."
)
