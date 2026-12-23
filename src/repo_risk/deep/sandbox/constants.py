"""Fixed settings of the deep-mode container sandbox."""

from __future__ import annotations

SANDBOX_USER = "65532:65532"
MAX_OUT = 64 << 20
ENGINE_ENV = {"MSYS_NO_PATHCONV": "1"}
PROXY_PORT = "3128"

# Hosts each kind of egress may reach. Nothing else is reachable from a sandbox.
ALLOW = {
    "npm": ["registry.npmjs.org"],
    "pypi": ["pypi.org", "files.pythonhosted.org"],
    "go": ["proxy.golang.org", "sum.golang.org", "vuln.go.dev"],
    "cargo": ["index.crates.io", "static.crates.io"],
    "github": ["github.com", "codeload.github.com"],
    "grype_db": ["grype.anchore.io"],
    "guarddog": [
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "hugovk.github.io",
        "packages.ecosyste.ms",
    ],
    "sigstore": ["tuf-repo-cdn.sigstore.dev", "rekor.sigstore.dev", "fulcio.sigstore.dev"],
}
