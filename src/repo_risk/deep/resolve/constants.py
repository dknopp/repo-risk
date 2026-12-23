"""Fixed settings of the resolve tier: what is resolved, and the exact commands and environments used."""

from __future__ import annotations

import re

TEST_DIR = re.compile(r"(^|/)(test|tests|__tests__|fixtures?|examples?|samples?|testdata|benchmarks?|docs?)(/|$)", re.I)
SKIP = {".git", "node_modules", "vendor", "bower_components", ".venv", "venv", "dist", "build", "target"}
NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb")
PY_LOCKS = ("poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock")
NPM_LOCK_COMMAND = (
    "npm install --package-lock-only --ignore-scripts --no-audit --no-fund "
    "--registry=https://registry.npmjs.org/ --cache /tmp/npm-cache --userconfig /dev/null 1>&2"
)
GO_RESOLVE_ENV = {
    "GOTOOLCHAIN": "local",
    "GOPROXY": "https://proxy.golang.org",
    "GOSUMDB": "sum.golang.org",
    "GOFLAGS": "-mod=mod",
    "CGO_ENABLED": "0",
    "GOMODCACHE": "/home/scanner/gomod",
    "GOCACHE": "/tmp/gocache",
    "GOPATH": "/tmp/go",
    "GONOSUMCHECK": "",
    "GOPRIVATE": "",
    "GOINSECURE": "",
    "GOVCS": "*:off",
}
CARGO_ENV = {
    "CARGO_HOME": "/tmp/cargo",
    "CARGO_NET_GIT_FETCH_WITH_CLI": "false",
    "CARGO_REGISTRIES_CRATES_IO_PROTOCOL": "sparse",
    "CARGO_TERM_COLOR": "never",
}
NPM_REGISTRY = "--registry=https://registry.npmjs.org/"
NPM_CONSUMER_COMMAND = (
    f"npm install --ignore-scripts --no-bin-links --no-audit --no-fund --omit=dev {NPM_REGISTRY} "
    f"--cache /tmp/npm-cache --userconfig /dev/null 1>&2 && npm audit signatures --json {NPM_REGISTRY} "
    "--cache /tmp/npm-cache --userconfig /dev/null; true"
)
PY_CONSUMER_COMMAND = (
    "uv pip compile --no-config --no-build --index-url https://pypi.org/simple "
    "--cache-dir /tmp/uv -o /w/resolved.txt req.in 1>&2 && "
    "python -m pip download --only-binary=:all: --no-deps --no-cache-dir -q "
    "--index-url https://pypi.org/simple -d /tmp/wheels -r /w/resolved.txt 1>&2 && cp /tmp/wheels/* /w/wheels/"
)
WHEEL_META_COMMAND = (
    "python -I /inner/wheel_meta.py /w/wheels /tmp/site && "
    "mkdir -p /w/site-packages && cp -r /tmp/site/. /w/site-packages/"
)
SAFE_FILENAME = re.compile(r"[A-Za-z0-9._+-]+")
NOTES = (
    "Resolved in hardened containers from manifest-only copies; no install scripts or builds were "
    "run. Consumer trees are the published package's own dependency tree as an end user installs it."
)
