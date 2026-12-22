"""Deep mode, analyze tier: run free scanners in hardened containers and summarise them.

Every scanner runs in its own fresh container with the project mounted read-only.
Network is "none" except where a tool must fetch its own data (the full git clone from
github.com, the Grype and Go vulnerability databases, GuardDog's package downloads), and
then only through the allowlist proxy. Where a tool would honour suppression files that
the project controls (.semgrepignore, nosemgrep comments, zizmor.yml, gitleaks:allow,
.poutine.yml), those are disabled, because the project is the thing under review.

  full clone + Betterleaks   secrets across the entire git history (redacted)
  full clone + sigverify     commit signatures checked locally against GitHub-published keys
  Syft + Grype               SBOMs of the source, resolved lockfiles and consumer trees; second vuln matcher
  govulncheck                call-graph reachability of Go vulnerabilities
  malcontent                 capability analysis of the source and consumer trees, and a
                             capability DIFF between the previous and current published release
  capa                       capabilities of bundled executables
  GuardDog                   malware heuristics on the source, the published artifact and the consumer lockfile
  zizmor + poutine           GitHub Actions / CI supply-chain analysis
  Opengrep                   SAST with the open opengrep-rules set
  ScanCode                   file-level license and copyright detection
  scc                        size and complexity

The code-analysis runners live in deep_code.py and the output summarisers in deep_summaries.py.

Usage: python -I deep_scan.py <run_dir>
"""

from __future__ import annotations

import json
import shutil
import sys
import urllib.parse
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import deep_code  # noqa: E402
from common import (  # noqa: E402
    Run,
    Status,
    all_dependencies,
    download,
    gh_paged,
    http_request,
    load_config,
    log,
    main_guard,
    read_text,
    run_from_argv,
    safe_call,
)
from deep_summaries import (  # noqa: E402
    brief,
    parse_json,
    safe_label,
    summarise_govulncheck,
    summarise_grype,
    summarise_leaks,
)
from extract import safe_extract  # noqa: E402
from sandbox import CONTAINER_DIR, Sandbox, detect_engine, read_egress_log  # noqa: E402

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


def raw(run: Run, record: dict, limit: int = 64 << 20) -> str:
    """The captured stdout of a sandbox run, or "" when there is none."""
    try:
        return read_text(run.root / record["output"], limit)
    except (OSError, KeyError):
        return ""


class Deep:
    """One deep scan: the run, its sandbox, its config and the results collected so far."""

    def __init__(self, run: Run, config: dict, sandbox: Sandbox) -> None:
        self.run, self.config, self.sandbox = run, config, sandbox
        self.deep = config.get("deep") or {}
        self.tools_config = self.deep.get("tools") or {}
        self.timeout = int(self.deep.get("tool_timeout_seconds", 1200))
        self.work = run.root / "deep"
        self.work.mkdir(parents=True, exist_ok=True)
        self.out: dict = {"tools": {}}
        self.resolve = run.read("resolve.json", {}) or {}
        self.src_mount = [(run.src, "/src", "ro")]
        self._pairs: list | None = None

    def enabled(self, name: str) -> bool:
        """Whether the config leaves this tool turned on."""
        return self.tools_config.get(name, "on") != "off"

    def put(self, name: str, summary: dict) -> None:
        """Record one tool's summary."""
        self.out["tools"][name] = summary

    def output(self, record: dict) -> Any:
        """The parsed JSON a sandbox run printed."""
        return parse_json(raw(self.run, record))

    def consumer_trees(self) -> list[dict]:
        """The resolve step's consumer trees that have files on disk."""
        return [
            item
            for item in self.resolve.get("items") or []
            if item.get("kind") == "consumer_tree" and item.get("files_dir")
        ]

    def dev_lookup(self) -> dict:
        """(name, version) -> whether that dependency is development-only."""
        return {
            (dep["name"], dep["version"]): bool(dep.get("dev_only"))
            for dep in all_dependencies(self.run, include_test=True)
        }

    def release_pairs(self) -> list:
        """Download the current and previous published release of each own package (data only)."""
        if self._pairs is None:
            releases = self.run.read("releases.json", {}) or {}
            self._pairs = [pair for package in releases.get("packages") or [] if (pair := self._release_pair(package))]
        return self._pairs

    def _release_pair(self, package: dict) -> dict | None:
        versions = [entry["version"] for entry in package.get("versions") or [] if entry.get("version")]
        current = package.get("latest")
        if not current or current not in versions or versions.index(current) == 0:
            return None
        previous = versions[versions.index(current) - 1]
        ecosystem, name = package.get("ecosystem"), package.get("name")
        label = safe_label(f"{ecosystem}-{name}")
        cap = int(self.config["acquire"]["max_artifact_mb"]) << 20
        got = {}
        for tag, version in zip(RELEASE_PAIR, (previous, current), strict=True):
            dest = self.work / "release_diff" / label / tag
            shutil.rmtree(dest, ignore_errors=True)
            url = safe_call(_artifact_url, ecosystem, name, version, default=None)
            if not url:
                break
            archive = self.run.tmp_dir / f"rd-{tag}"
            if safe_call(download, url, archive, cap, default=None) is None:
                break
            strip = 1 if ecosystem in ("npm", "crates.io") else 0
            safe_call(safe_extract, archive, dest, strip_components=strip, default=None)
            archive.unlink()
            got[tag] = dest
        if len(got) != len(RELEASE_PAIR):
            return None
        return {
            "label": label,
            "prev": got["prev"],
            "cur": got["cur"],
            "prev_version": previous,
            "cur_version": current,
        }


# -------------------------------------------------------------------- registry URLs


def _artifact_url(ecosystem: str, name: str, version: str) -> str | None:
    if ecosystem == "npm":
        package = urllib.parse.quote(name, safe="@").replace("/", "%2F")
        meta = http_request(f"https://registry.npmjs.org/{package}/{urllib.parse.quote(version)}", timeout=60)
        return (meta.get("dist") or {}).get("tarball")
    if ecosystem == "PyPI":
        meta = http_request(
            f"https://pypi.org/pypi/{urllib.parse.quote(name)}/{urllib.parse.quote(version)}/json", timeout=60
        )
        files = meta.get("urls") or []
        chosen = (
            next((entry for entry in files if entry.get("packagetype") == "sdist"), None)
            or next((entry for entry in files if entry.get("filename", "").endswith("-none-any.whl")), None)
            or (files[0] if files else None)
        )
        return chosen.get("url") if chosen else None
    if ecosystem == "crates.io":
        return f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
    return None


# -------------------------------------------------------------------- history tools


def full_clone(deep: Deep) -> str | None:
    """Clone the full history into a container volume; return the volume, or None when it failed."""
    target = deep.run.target
    volume = deep.sandbox.volume("fullclone")  # git needs chmod, which Windows bind mounts refuse
    url = f"https://github.com/{target['owner']}/{target['repo']}.git"
    env = {
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_LFS_SKIP_SMUDGE": "1",
    }
    with deep.sandbox.egress(["github"], "clone") as egress_log:
        record = deep.sandbox.run_tool(
            "full-clone",
            "tools",
            ["sh", "-c", 'rm -rf "$0" && exec "$@"', FULL_CLONE, *GIT_CLONE_ARGS, url, FULL_CLONE],
            mounts=[(volume, "/home/scanner", "rw")],
            network="egress",
            env=env,
            timeout=int(deep.deep.get("clone_timeout_seconds", 1800)),
        )
    size_script = (
        f"du -sb {FULL_CLONE} | cut -f1; git --git-dir={FULL_CLONE} -c safe.directory='*' rev-list --all --count"
    )
    size = deep.sandbox.run_tool(
        "full-clone-info",
        "tools",
        ["sh", "-c", size_script],
        mounts=[(volume, "/home/scanner", "ro")],
        timeout=300,
    )
    numbers = raw(deep.run, size).split()
    deep.put(
        "full_clone",
        {
            **brief(record),
            "bytes": int(numbers[0]) if numbers and numbers[0].isdigit() else None,
            "commits": int(numbers[1]) if len(numbers) > 1 and numbers[1].isdigit() else None,
            "storage": "container volume (removed after the run)",
            "egress": read_egress_log(egress_log),
        },
    )
    return volume if record["status"] == Status.OK and size["status"] == Status.OK else None


def secrets(deep: Deep, repo: str | None) -> None:
    """Betterleaks over the full history (when cloned) and the source tree."""
    if not deep.enabled("betterleaks"):
        return
    summary = {}
    if repo:
        record = deep.sandbox.run_tool(
            "betterleaks-history",
            "tools",
            ["betterleaks", "git", FULL_CLONE, "--log-opts=--all", *LEAKS_REPORT_ARGS],
            mounts=[(repo, "/home/scanner", "ro")],
            workdir="/tmp",
            timeout=deep.timeout,
        )
        summary["history"] = {**brief(record), "findings": summarise_leaks(deep.output(record))}
    record = deep.sandbox.run_tool(
        "betterleaks-tree",
        "tools",
        ["betterleaks", "dir", "/src", *LEAKS_REPORT_ARGS],
        mounts=deep.src_mount,
        workdir="/tmp",
        timeout=deep.timeout,
    )
    summary["tree"] = {**brief(record), "findings": summarise_leaks(deep.output(record))}
    deep.put("betterleaks", summary)


def _published_keys(logins: list[str]) -> dict:
    keys: dict = {}
    for login in logins:
        gpg = safe_call(gh_paged, f"/users/{login}/gpg_keys", max_items=50, default=[]) or []
        ssh = safe_call(gh_paged, f"/users/{login}/ssh_signing_keys", max_items=50, default=[]) or []
        keys[login] = {
            "gpg": [key["raw_key"] for key in gpg if key.get("raw_key")],
            "ssh": [key["key"] for key in ssh if key.get("key")],
        }
    web_flow = safe_call(http_request, "https://github.com/web-flow.gpg", raw=True, default=None)
    if web_flow:
        key_text = web_flow.decode("utf-8", "replace") if isinstance(web_flow, bytes) else str(web_flow)
        keys["web-flow"] = {"gpg": [key_text], "ssh": []}
    return keys


def sigverify(deep: Deep, repo: str | None) -> None:
    """Check commit signatures locally against the keys each author publishes on GitHub."""
    if not repo or not deep.enabled("sigverify"):
        return
    history = deep.run.read("history.json", {}) or {}
    commits = [
        {"sha": commit["sha"], "author_login": commit.get("author_login"), "github_verified": commit.get("verified")}
        for commit in history.get("commits") or []
    ][: int(deep.deep.get("max_sigverify_commits", 300))]
    authors = Counter(commit["author_login"] for commit in commits if commit.get("author_login"))
    keys = _published_keys([login for login, _ in authors.most_common(40)])
    job_dir = deep.work / "sigverify"
    job_dir.mkdir(parents=True, exist_ok=True)
    (job_dir / "job.json").write_text(json.dumps({"commits": commits, "keys": keys}), encoding="utf-8")
    record = deep.sandbox.run_tool(
        "sigverify",
        "tools",
        ["python", "-I", "/inner/sigverify.py"],
        mounts=[(repo, "/home/scanner", "ro"), (job_dir, "/in", "ro"), (CONTAINER_DIR / "inner", "/inner", "ro")],
        timeout=deep.timeout,
    )
    report = deep.output(record) or {}
    results = report.get("results") or []
    signed = [outcome for outcome in results if outcome.get("status") == "signed"]

    def github_verified(outcome: dict) -> bool:
        return str(outcome.get("github_verified")).lower() == "true"

    deep.put(
        "sigverify",
        {
            **brief(record),
            "commits_checked": len(results),
            "signed": len(signed),
            "unsigned": sum(outcome.get("status") == "unsigned" for outcome in results),
            "keys_loaded": {"gpg": report.get("gpg_keys_loaded"), "ssh": report.get("ssh_keys_loaded")},
            "authors_with_published_keys": sorted(
                login for login, found in keys.items() if found["gpg"] or found["ssh"]
            ),
            "github_verified_but_not_locally": [
                outcome for outcome in signed if github_verified(outcome) and outcome.get("local_verified") is False
            ][:50],
            "locally_verified_but_not_github": [
                outcome for outcome in signed if not github_verified(outcome) and outcome.get("local_verified")
            ][:50],
            "signed_by_other_account": [outcome for outcome in signed if outcome.get("signed_by_other_account")][:50],
            "note": "Local verification uses keys currently published on each author's GitHub account; a key the "
            "author later removed makes an old signature unverifiable locally without implying forgery.",
        },
    )


# -------------------------------------------------------------------- dependency tools


def _sbom_targets(deep: Deep) -> dict:
    targets = {"source": [(deep.run.src, "/scan/src", "ro")]}
    resolved = deep.run.root / "resolved"
    if resolved.is_dir():
        targets["source"].append((resolved, "/scan/resolved", "ro"))
    consumer_dirs = [item["files_dir"] for item in deep.consumer_trees()]
    if consumer_dirs:
        targets["consumer"] = [
            (deep.run.root / files_dir, f"/scan/c{number}", "ro") for number, files_dir in enumerate(consumer_dirs)
        ]
    return targets


def sbom_and_grype(deep: Deep) -> None:
    """Syft SBOMs of the source and consumer trees, then Grype over each SBOM."""
    if not deep.enabled("syft"):
        return
    targets = _sbom_targets(deep)
    sbom_dir = deep.work / "sbom"
    sbom_dir.mkdir(parents=True, exist_ok=True)
    summary: dict = {}
    for name, mounts in targets.items():
        # the source SBOM includes dev dependencies: they run on maintainer machines and in CI
        include_dev = "true" if name == "source" else "false"
        record = deep.sandbox.run_tool(
            f"syft-{name}",
            "tools",
            ["syft", "scan", "dir:/scan", "-q", "--exclude", "./**/.git/**"]
            + ["-o", f"cyclonedx-json=/out/{name}.cdx.json", "-o", f"syft-json=/out/{name}.syft.json"],
            mounts=[*mounts, (sbom_dir, "/out", "rw")],
            env={**SYFT_ENV, "SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES": include_dev},
            workdir="/tmp",
            timeout=deep.timeout,
        )
        sbom = parse_json(read_text(sbom_dir / f"{name}.syft.json", 256 << 20)) or {}
        artifacts = sbom.get("artifacts") or []
        summary[name] = {
            **brief(record),
            "sbom_cyclonedx": f"deep/sbom/{name}.cdx.json",
            "packages": len(artifacts),
            "by_type": dict(Counter(artifact.get("type") for artifact in artifacts).most_common(12)),
        }
    deep.put("syft", summary)
    if deep.enabled("grype"):
        _grype(deep, targets, sbom_dir)


def _grype(deep: Deep, targets: dict, sbom_dir: Path) -> None:
    grype_db = deep.sandbox.volume("grype-db", persistent=True)  # kept between runs; updated in place
    grype_env = {**SYFT_ENV, "GRYPE_DB_CACHE_DIR": "/home/scanner/grype-db"}
    with deep.sandbox.egress(["grype_db"], "grype-db") as egress_log:
        update = deep.sandbox.run_tool(
            "grype-db-update",
            "tools",
            ["grype", "db", "update"],
            mounts=[(grype_db, "/home/scanner", "rw")],
            network="egress",
            env=grype_env,
            workdir="/tmp",
            timeout=1800,
        )
    summary: dict = {"db_update": {**brief(update), "egress": read_egress_log(egress_log)}}
    for name in targets:
        record = deep.sandbox.run_tool(
            f"grype-{name}",
            "tools",
            ["grype", f"sbom:/sbom/{name}.syft.json", "-o", "json", "-q"],
            mounts=[(sbom_dir, "/sbom", "ro"), (grype_db, "/home/scanner", "ro")],
            env={**grype_env, "GRYPE_DB_AUTO_UPDATE": "false"},
            workdir="/tmp",
            timeout=deep.timeout,
        )
        summary[name] = {**brief(record), **summarise_grype(deep.output(record), deep.dev_lookup())}
    deep.put("grype", summary)


def govulncheck(deep: Deep) -> None:
    """govulncheck call-graph reachability for up to five resolved Go modules."""
    if not deep.enabled("govulncheck"):
        return
    items = [
        item
        for item in deep.resolve.get("items") or []
        if item.get("ecosystem") == "Go" and item.get("status") == Status.OK
    ]
    if not items:
        return
    summary = {}
    cache = items[0]["module_cache_volume"]
    for item in items[:5]:
        module_dir = Path(item["manifest"]).parent.as_posix()
        module_dir = "" if module_dir == "." else module_dir
        with deep.sandbox.egress(["go"], f"govuln-{len(summary)}") as egress_log:
            record = deep.sandbox.run_tool(
                f"govulncheck-{len(summary)}",
                "go",
                ["govulncheck", "-format", "json", "./..."],
                mounts=[(deep.run.src, "/src", "ro"), (cache, "/home/scanner", "ro")],
                network="egress",
                env=GO_ENV,
                workdir=f"/src/{module_dir}" if module_dir else "/src",
                timeout=deep.timeout,
                ok_codes=(0, 3),
            )
        summary[module_dir or "."] = {
            **brief(record),
            **summarise_govulncheck(raw(deep.run, record)),
            "egress": read_egress_log(egress_log),
        }
    deep.put("govulncheck", summary)


# -------------------------------------------------------------------- main


@main_guard
def main() -> None:
    """Run every enabled deep-mode tool and write data/deep_scan.json."""
    run = run_from_argv(__doc__)
    config = load_config()
    engine = detect_engine(config)
    if not engine.get("ok"):
        run.write("deep_scan.json", {"status": "engine_unavailable", "engine": engine})
        log(f"deep_scan: no container engine ({engine.get('error')})")
        return
    sandbox = Sandbox(run, config, engine)
    deep = Deep(run, config, sandbox)
    errors = []

    def step(label: str, func: Callable[..., Any], *args: Any) -> Any:
        try:
            return func(*args)
        except Exception as error:  # noqa: BLE001 - per-step guard: one failing scanner is recorded, never ends the run
            errors.append(f"{label}: {type(error).__name__}: {error}"[:400])
            log(f"deep_scan: {label} failed: {error}")
            return None

    try:
        repo = step("full clone", full_clone, deep) if deep.enabled("full_clone") else None
        step("betterleaks", secrets, deep, repo)
        step("sigverify", sigverify, deep, repo)
        for label, func in [
            ("syft/grype", sbom_and_grype),
            ("govulncheck", govulncheck),
            ("malcontent", deep_code.malcontent),
            ("capa", deep_code.capa),
            ("guarddog", deep_code.guarddog),
            ("ci", deep_code.ci_workflows),
            ("opengrep", deep_code.opengrep),
            ("scancode", deep_code.scancode),
            ("scc", deep_code.scc),
        ]:
            step(label, func, deep)
    finally:
        sandbox.cleanup(volumes=True)
    images = {key: image["ref"] for key, image in sandbox.image_report().items()}
    run.write(
        "deep_scan.json",
        {
            "status": Status.OK,
            "engine": {key: engine.get(key) for key in ("engine", "version", "arch")},
            "images": images,
            **deep.out,
            "errors": errors,
            "sandbox_runs": sandbox.log,
            "notes": "Every tool ran in a fresh read-only, capability-free container as an unprivileged "
            "user; network was off unless the tool needed its own data, and then limited to "
            "an allowlist. Project suppression files and inline ignore comments were disabled.",
        },
    )
    log(f"deep_scan: {len(deep.out['tools'])} tools, {len(errors)} errors")


if __name__ == "__main__":
    main()
