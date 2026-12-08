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

Usage: python -I deep_scan.py <run_dir>
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import urllib.parse
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import (Run, download, gh, gh_paged, http_request, load_config, log, main_guard, own_packages,  # noqa: E402
                    read_text, run_from_argv, safe_call, safe_extract)
from sandbox import CONTAINER_DIR, Sandbox, detect_engine, read_egress_log  # noqa: E402

TEST_GLOBS = ["test", "tests", "__tests__", "fixtures", "fixture", "testdata", "examples", "example", "node_modules", "vendor"]


def raw(run: Run, rec: dict, limit: int = 64 << 20) -> str:
    try:
        return read_text(os.path.join(run.root, rec["output"]), limit)
    except (OSError, KeyError):
        return ""


def jload(text: str):
    text = text.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        # first JSON value on the stream (some tools print a trailer)
        try:
            obj, _ = json.JSONDecoder().raw_decode(text[text.index("{") if "{" in text else 0:])
            return obj
        except ValueError:
            return None


def jsonl(text: str) -> list:
    out = []
    for ln in text.splitlines():
        ln = ln.strip()
        if ln.startswith("{"):
            try:
                out.append(json.loads(ln))
            except ValueError:
                pass
    return out


def brief(rec: dict) -> dict:
    return {k: rec.get(k) for k in ("status", "exit_code", "seconds", "output", "truncated") if rec.get(k) is not None} | \
        ({"stderr_tail": rec.get("stderr_tail", "")[-600:]} if rec.get("status") != "ok" else {})


class Deep:
    def __init__(self, run: Run, cfg: dict, sb: Sandbox):
        self.run, self.cfg, self.sb = run, cfg, sb
        self.deep = cfg.get("deep") or {}
        self.tools_cfg = self.deep.get("tools") or {}
        self.t = int(self.deep.get("tool_timeout_seconds", 1200))
        self.work = os.path.join(run.root, "deep")
        os.makedirs(self.work, exist_ok=True)
        self.out: dict = {"tools": {}}
        self.resolve = run.read("resolve.json", {}) or {}
        self.src_mount = [(run.src, "/src", "ro")]

    def on(self, name: str) -> bool:
        return self.tools_cfg.get(name, "on") != "off"

    def put(self, name: str, val: dict) -> None:
        self.out["tools"][name] = val

    # ---------------------------------------------------------------- full clone
    def full_clone(self) -> str | None:
        t = self.run.target
        vol = self.sb.volume("fullclone")  # git needs chmod, which Windows bind mounts refuse
        url = f"https://github.com/{t['owner']}/{t['repo']}.git"
        cmd = ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
               "-c", "transfer.fsckObjects=true", "-c", "credential.helper=", "clone", "--bare", "--quiet",
               "--no-recurse-submodules", url, "/home/scanner/full.git"]
        env = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
        with self.sb.egress(["github"], "clone") as elog:
            rec = self.sb.run_tool("full-clone", "tools", ["sh", "-c", 'rm -rf "$0" && exec "$@"', "/home/scanner/full.git", *cmd],
                                   mounts=[(vol, "/home/scanner", "rw")], network="egress", env=env,
                                   timeout=int(self.deep.get("clone_timeout_seconds", 1800)))
        info = self.sb.run_tool("full-clone-info", "tools",
                                ["sh", "-c", "du -sb /home/scanner/full.git | cut -f1; git --git-dir=/home/scanner/full.git "
                                 "-c safe.directory='*' rev-list --all --count"],
                                mounts=[(vol, "/home/scanner", "ro")], timeout=300)
        nums = raw(self.run, info).split()
        self.put("full_clone", {**brief(rec), "bytes": int(nums[0]) if nums and nums[0].isdigit() else None,
                                "commits": int(nums[1]) if len(nums) > 1 and nums[1].isdigit() else None,
                                "storage": "container volume (removed after the run)", "egress": read_egress_log(elog)})
        return vol if rec["status"] == "ok" and info["status"] == "ok" else None

    # ---------------------------------------------------------------- secrets in history
    def secrets(self, repo: str | None) -> None:
        if not self.on("betterleaks"):
            return
        res = {}
        if repo:
            rec = self.sb.run_tool("betterleaks-history", "tools",
                                   ["betterleaks", "git", "/home/scanner/full.git", "--log-opts=--all", "--report-format", "json",
                                    "--report-path", "/dev/stdout", "--redact", "--no-banner", "--exit-code", "0",
                                    "--ignore-gitleaks-allow", "--log-level", "error"],
                                   mounts=[(repo, "/home/scanner", "ro")], workdir="/tmp", timeout=self.t)
            res["history"] = {**brief(rec), "findings": _leaks(jload(raw(self.run, rec)))}
        rec = self.sb.run_tool("betterleaks-tree", "tools",
                               ["betterleaks", "dir", "/src", "--report-format", "json", "--report-path", "/dev/stdout",
                                "--redact", "--no-banner", "--exit-code", "0", "--ignore-gitleaks-allow", "--log-level", "error"],
                               mounts=self.src_mount, workdir="/tmp", timeout=self.t)
        res["tree"] = {**brief(rec), "findings": _leaks(jload(raw(self.run, rec)))}
        self.put("betterleaks", res)

    # ---------------------------------------------------------------- signatures
    def sigverify(self, repo: str | None) -> None:
        if not repo or not self.on("sigverify"):
            return
        hist = self.run.read("history.json", {}) or {}
        commits = [{"sha": c["sha"], "author_login": c.get("author_login"), "github_verified": c.get("verified")}
                   for c in hist.get("commits") or []][: int(self.deep.get("max_sigverify_commits", 300))]
        logins = [lg for lg, _ in Counter(c["author_login"] for c in commits if c.get("author_login")).most_common(40)]
        keys: dict = {}
        for lg in logins:
            g = safe_call(gh_paged, f"/users/{lg}/gpg_keys", max_items=50, default=[]) or []
            s = safe_call(gh_paged, f"/users/{lg}/ssh_signing_keys", max_items=50, default=[]) or []
            keys[lg] = {"gpg": [k["raw_key"] for k in g if k.get("raw_key")], "ssh": [k["key"] for k in s if k.get("key")]}
        wf = safe_call(http_request, "https://github.com/web-flow.gpg", raw=True, default=None)
        if wf:
            keys["web-flow"] = {"gpg": [wf.decode("utf-8", "replace") if isinstance(wf, bytes) else str(wf)], "ssh": []}
        jobdir = os.path.join(self.work, "sigverify")
        os.makedirs(jobdir, exist_ok=True)
        with open(os.path.join(jobdir, "job.json"), "w", encoding="utf-8") as f:
            json.dump({"commits": commits, "keys": keys}, f)
        rec = self.sb.run_tool("sigverify", "tools", ["python", "-I", "/inner/sigverify.py"],
                               mounts=[(repo, "/home/scanner", "ro"), (jobdir, "/in", "ro"),
                                       (os.path.join(CONTAINER_DIR, "inner"), "/inner", "ro")], timeout=self.t)
        data = jload(raw(self.run, rec)) or {}
        rs = data.get("results") or []
        signed = [r for r in rs if r.get("status") == "signed"]

        def gv(r):
            return str(r.get("github_verified")).lower() == "true"
        self.put("sigverify", {
            **brief(rec), "commits_checked": len(rs), "signed": len(signed), "unsigned": sum(r.get("status") == "unsigned" for r in rs),
            "keys_loaded": {"gpg": data.get("gpg_keys_loaded"), "ssh": data.get("ssh_keys_loaded")},
            "authors_with_published_keys": sorted(k for k, v in keys.items() if v["gpg"] or v["ssh"]),
            "github_verified_but_not_locally": [r for r in signed if gv(r) and r.get("local_verified") is False][:50],
            "locally_verified_but_not_github": [r for r in signed if not gv(r) and r.get("local_verified")][:50],
            "signed_by_other_account": [r for r in signed if r.get("signed_by_other_account")][:50],
            "note": "Local verification uses keys currently published on each author's GitHub account; a key the author "
                    "later removed makes an old signature unverifiable locally without implying forgery.",
        })

    # ---------------------------------------------------------------- SBOM + Grype
    def sbom_and_grype(self) -> None:
        if not self.on("syft"):
            return
        targets = {"source": [(self.run.src, "/scan/src", "ro")]}
        resolved = os.path.join(self.run.root, "resolved")
        if os.path.isdir(resolved):
            targets["source"].append((resolved, "/scan/resolved", "ro"))
        consumer_dirs = [i["files_dir"] for i in self.resolve.get("items") or [] if i.get("kind") == "consumer_tree" and i.get("files_dir")]
        if consumer_dirs:
            targets["consumer"] = [(os.path.join(self.run.root, d), f"/scan/c{n}", "ro") for n, d in enumerate(consumer_dirs)]
        sbom_dir = os.path.join(self.work, "sbom")
        os.makedirs(sbom_dir, exist_ok=True)
        env = {"SYFT_CHECK_FOR_APP_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false"}
        res: dict = {}
        for name, mounts in targets.items():
            # the source SBOM includes dev dependencies: they run on maintainer machines and in CI
            senv = {**env, "SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES": "true" if name == "source" else "false"}
            rec = self.sb.run_tool(f"syft-{name}", "tools",
                                   ["syft", "scan", "dir:/scan", "-q", "--exclude", "./**/.git/**",
                                    "-o", f"cyclonedx-json=/out/{name}.cdx.json", "-o", f"syft-json=/out/{name}.syft.json"],
                                   mounts=mounts + [(sbom_dir, "/out", "rw")], env=senv, workdir="/tmp", timeout=self.t)
            sj = jload(read_text(os.path.join(sbom_dir, f"{name}.syft.json"), 256 << 20)) or {}
            arts = sj.get("artifacts") or []
            res[name] = {**brief(rec), "sbom_cyclonedx": f"deep/sbom/{name}.cdx.json", "packages": len(arts),
                         "by_type": dict(Counter(a.get("type") for a in arts).most_common(12))}
        self.put("syft", res)
        if not self.on("grype"):
            return
        db = self.sb.volume("grype-db", persistent=True)  # kept between runs; updated in place
        genv = {**env, "GRYPE_DB_CACHE_DIR": "/home/scanner/grype-db"}
        with self.sb.egress(["grype_db"], "grype-db") as elog:
            upd = self.sb.run_tool("grype-db-update", "tools", ["grype", "db", "update"], mounts=[(db, "/home/scanner", "rw")],
                                   network="egress", env=genv, workdir="/tmp", timeout=1800)
        gres: dict = {"db_update": {**brief(upd), "egress": read_egress_log(elog)}}
        for name in targets:
            rec = self.sb.run_tool(f"grype-{name}", "tools",
                                   ["grype", f"sbom:/sbom/{name}.syft.json", "-o", "json", "-q"],
                                   mounts=[(sbom_dir, "/sbom", "ro"), (db, "/home/scanner", "ro")],
                                   env={**genv, "GRYPE_DB_AUTO_UPDATE": "false"}, workdir="/tmp", timeout=self.t)
            gres[name] = {**brief(rec), **_grype(jload(raw(self.run, rec)), self.dev_lookup())}
        self.put("grype", gres)

    def dev_lookup(self) -> dict:
        from common import all_dependencies
        return {(d["name"], d["version"]): bool(d.get("dev_only")) for d in all_dependencies(self.run, include_test=True)}

    # ---------------------------------------------------------------- govulncheck
    def govulncheck(self) -> None:
        if not self.on("govulncheck"):
            return
        items = [i for i in self.resolve.get("items") or [] if i.get("ecosystem") == "Go" and i.get("status") == "ok"]
        if not items:
            return
        res = {}
        cache = items[0]["module_cache_volume"]
        for i in items[:5]:
            d = os.path.dirname(i["manifest"])
            env = {"GOTOOLCHAIN": "local", "GOFLAGS": "-mod=readonly", "GOPROXY": "off", "CGO_ENABLED": "0",
                   "GOMODCACHE": "/home/scanner/gomod", "GOCACHE": "/tmp/gocache", "GOPATH": "/tmp/go", "GOVCS": "*:off"}
            with self.sb.egress(["go"], f"govuln-{len(res)}") as elog:
                rec = self.sb.run_tool(f"govulncheck-{len(res)}", "go", ["govulncheck", "-format", "json", "./..."],
                                       mounts=[(self.run.src, "/src", "ro"), (cache, "/home/scanner", "ro")], network="egress",
                                       env=env, workdir=f"/src/{d}" if d else "/src", timeout=self.t, ok_codes=(0, 3))
            res[d or "."] = {**brief(rec), **_govuln(raw(self.run, rec)), "egress": read_egress_log(elog)}
        self.put("govulncheck", res)

    # ---------------------------------------------------------------- malcontent
    def malcontent(self) -> None:
        if not self.on("malcontent"):
            return
        res: dict = {}
        common_flags = ["--format", "json", "--min-risk", "medium"]
        rec = self.sb.run_tool("malcontent-src", "malcontent", [*common_flags, "analyze", "/src"], mounts=self.src_mount,
                               timeout=self.t, ok_codes=(0, 1))
        res["source"] = {**brief(rec), **_mal(jload(raw(self.run, rec)))}
        for i in self.resolve.get("items") or []:
            if i.get("kind") == "consumer_tree" and i.get("files_dir"):
                lbl = re.sub(r"[^A-Za-z0-9_.-]", "_", i.get("package", "consumer"))[:60]
                rec = self.sb.run_tool(f"malcontent-consumer-{lbl}", "malcontent", [*common_flags, "analyze", "/scan"],
                                       mounts=[(os.path.join(self.run.root, i["files_dir"]), "/scan", "ro")],
                                       timeout=self.t, ok_codes=(0, 1))
                res[f"consumer {i.get('package')}"] = {**brief(rec), **_mal(jload(raw(self.run, rec)))}
        for pair in self.release_pairs():
            rec = self.sb.run_tool(f"malcontent-diff-{pair['label']}", "malcontent",
                                   ["--format", "json", "--min-risk", "low", "diff", "/prev", "/cur"],
                                   mounts=[(pair["prev"], "/prev", "ro"), (pair["cur"], "/cur", "ro")],
                                   timeout=self.t, ok_codes=(0, 1))
            res[f"diff {pair['label']}"] = {**brief(rec), "previous": pair["prev_version"], "current": pair["cur_version"],
                                           **_maldiff(jload(raw(self.run, rec)))}
        self.put("malcontent", res)

    def release_pairs(self) -> list:
        """Download the current and previous published release of each own package (data only)."""
        if hasattr(self, "_pairs"):
            return self._pairs
        pairs = []
        rel = self.run.read("releases.json", {}) or {}
        cap = int(self.cfg["acquire"]["max_artifact_mb"]) << 20
        for p in rel.get("packages") or []:
            vers = [v["version"] for v in p.get("versions") or [] if v.get("version")]
            cur = p.get("latest")
            if not cur or cur not in vers or vers.index(cur) == 0:
                continue
            prev = vers[vers.index(cur) - 1]
            eco, name = p.get("ecosystem"), p.get("name")
            label = re.sub(r"[^A-Za-z0-9_.-]", "_", f"{eco}-{name}")[:60]
            base = os.path.join(self.work, "release_diff", label)
            got = {}
            for tag, ver in (("prev", prev), ("cur", cur)):
                dest = os.path.join(base, tag)
                shutil.rmtree(dest, ignore_errors=True)
                url = safe_call(_artifact_url, eco, name, ver, default=None)
                if not url:
                    break
                tmpf = os.path.join(self.run.tmp, f"rd-{tag}")
                if safe_call(download, url, tmpf, cap, default=None) is None:
                    break
                safe_call(safe_extract, tmpf, dest, strip_components=1 if eco in ("npm", "crates.io") else 0, default=None)
                os.remove(tmpf)
                got[tag] = dest
            if len(got) == 2:
                pairs.append({"label": label, "prev": got["prev"], "cur": got["cur"], "prev_version": prev, "cur_version": cur})
        self._pairs = pairs
        return pairs

    # ---------------------------------------------------------------- capa
    def capa(self) -> None:
        if not self.on("capa"):
            return
        inv = self.run.read("inventory.json", {}) or {}
        exes = [b for b in inv.get("binary_files") or [] if b.get("kind") in ("ELF executable", "PE/Windows executable", "Mach-O")
                and b.get("bytes", 0) < 60 << 20][: int(self.deep.get("max_capa_binaries", 15))]
        res = {}
        for n, b in enumerate(exes):
            rec = self.sb.run_tool(f"capa-{n}", "tools", ["capa", "-j", f"/src/{b['path']}"], mounts=self.src_mount,
                                   workdir="/tmp", timeout=600, ok_codes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14))
            res[b["path"]] = {**brief(rec), **_capa(jload(raw(self.run, rec)))}
        self.put("capa", {"binaries_analysed": len(exes), "results": res})

    # ---------------------------------------------------------------- GuardDog
    def guarddog(self) -> None:
        if not self.on("guarddog"):
            return
        has = lambda *p: os.path.exists(os.path.join(self.run.src, *p))  # noqa: E731
        res: dict = {}
        ecos = [e for e, ok in (("npm", has("package.json")), ("pypi", has("pyproject.toml") or has("setup.py") or has("setup.cfg")),
                                ("go", has("go.mod")), ("github_action", has("action.yml") or has("action.yaml"))) if ok]
        for eco in ecos:
            rec = self.sb.run_tool(f"guarddog-src-{eco}", "tools", ["guarddog", eco, "scan", "/src", "--output-format", "json"],
                                   mounts=self.src_mount, workdir="/tmp", timeout=self.t, ok_codes=(0, 1), read_only=False)
            res[f"source {eco}"] = {**brief(rec), **_gd(jload(raw(self.run, rec)))}
        for pair in self.release_pairs():
            eco = pair["label"].split("-", 1)[0].lower()
            eco = {"pypi": "pypi", "npm": "npm"}.get(eco)
            if eco:
                rec = self.sb.run_tool(f"guarddog-artifact-{pair['label']}", "tools",
                                       ["guarddog", eco, "scan", "/art", "--output-format", "json"],
                                       mounts=[(pair["cur"], "/art", "ro")], workdir="/tmp", timeout=self.t, ok_codes=(0, 1),
                                       read_only=False)
                res[f"published {pair['label']} {pair['cur_version']}"] = {**brief(rec), **_gd(jload(raw(self.run, rec)))}
        if self.deep.get("guarddog_verify_consumer_tree", True):
            # WHOIS lane: GuardDog's maintainer-email-domain rules look up domain registration dates.
            whois = bool(self.deep.get("guarddog_whois", True))
            for i in self.resolve.get("items") or []:
                if i.get("kind") != "consumer_tree" or not i.get("files_dir"):
                    continue
                d = os.path.join(self.run.root, i["files_dir"])
                if i.get("ecosystem") == "npm" and os.path.isfile(os.path.join(d, "package.json")):
                    eco, kinds, target = "npm", ["npm", "guarddog"], "/w/package.json"
                elif i.get("ecosystem") == "PyPI" and os.path.isfile(os.path.join(d, "resolved.txt")):
                    eco, kinds, target = "pypi", ["pypi", "guarddog"], "/w/resolved.txt"
                else:
                    continue
                lbl = re.sub(r"[^A-Za-z0-9_.-]", "_", i.get("package", "consumer"))[:60]
                with self.sb.egress(kinds, f"guarddog-verify-{eco}", whois=whois) as elog:
                    rec = self.sb.run_tool(f"guarddog-verify-{eco}-{lbl}", "tools",
                                           ["guarddog", eco, "verify", target, "--output-format", "json"],
                                           mounts=[(d, "/w", "ro")], network="egress", workdir="/tmp",
                                           timeout=int(self.deep.get("guarddog_verify_timeout_seconds", 2400)), ok_codes=(0, 1),
                                           read_only=False)
                res[f"verify {i.get('package')}"] = {**brief(rec), **_gd(jload(raw(self.run, rec)), whois),
                                                     "egress": read_egress_log(elog)}
        self.put("guarddog", res)

    # ---------------------------------------------------------------- CI analysers
    def ci(self) -> None:
        if not os.path.isdir(os.path.join(self.run.src, ".github")):
            self.put("zizmor", {"status": "skipped", "reason": "no .github directory"})
            return
        if self.on("zizmor"):
            rec = self.sb.run_tool("zizmor", "tools", ["zizmor", "--offline", "--no-config", "--no-ignores", "--persona", "auditor",
                                                       "--format", "json", "/src"],
                                   mounts=self.src_mount, workdir="/tmp", timeout=self.t, ok_codes=tuple(range(0, 20)))
            self.put("zizmor", {**brief(rec), **_zizmor(jload(raw(self.run, rec)))})
        if self.on("poutine"):
            rec = self.sb.run_tool("poutine", "tools",
                                   ["sh", "-c", ": > /tmp/poutine.yml; poutine analyze_local /src --config /tmp/poutine.yml "
                                    "--format json --quiet --disable-version-check"],
                                   mounts=self.src_mount, workdir="/tmp", timeout=self.t, ok_codes=(0, 10))
            self.put("poutine", {**brief(rec), **_poutine(jload(raw(self.run, rec)))})

    # ---------------------------------------------------------------- Opengrep
    def opengrep(self) -> None:
        if not self.on("opengrep"):
            return
        inv = self.run.read("inventory.json", {}) or {}
        exts = {e.get("ext") if isinstance(e, dict) else e[0] for e in inv.get("top_extensions") or []}
        langs = {".js": ["javascript"], ".mjs": ["javascript"], ".cjs": ["javascript"], ".ts": ["typescript", "javascript"],
                 ".tsx": ["typescript"], ".py": ["python"], ".go": ["go"], ".java": ["java"], ".kt": ["kotlin"], ".rb": ["ruby"],
                 ".php": ["php"], ".c": ["c"], ".cpp": ["c"], ".rs": ["rust"], ".cs": ["csharp"], ".scala": ["scala"],
                 ".sh": ["bash"], ".swift": ["swift"]}
        dirs = sorted({d for e in exts if e for d in langs.get(e, [])})
        if not dirs:
            self.put("opengrep", {"status": "skipped", "reason": "no supported language detected"})
            return
        configs = []
        for d in dirs:
            configs += ["--config", f"/opt/opengrep-rules/{d}"]
        excl = [x for g in TEST_GLOBS for x in ("--exclude", g)]
        rec = self.sb.run_tool("opengrep", "tools",
                               ["opengrep", "scan", *configs, "--json", "--disable-nosem", "--x-ignore-semgrepignore-files",
                                "--severity", "ERROR", "--severity", "WARNING", "--timeout", "30", "--max-target-bytes", "2000000",
                                "-j", "2", *excl, "/src"],
                               mounts=self.src_mount, workdir="/tmp", timeout=self.t, ok_codes=(0, 1, 2))
        self.put("opengrep", {**brief(rec), "rule_sets": dirs, **_opengrep(jload(raw(self.run, rec)))})

    # ---------------------------------------------------------------- ScanCode
    def scancode(self) -> None:
        if not self.on("scancode"):
            return
        outdir = os.path.join(self.work, "scancode")
        os.makedirs(outdir, exist_ok=True)
        ign = [x for g in ("*/node_modules/*", "*/.git/*", "*/vendor/*") for x in ("--ignore", g)]
        rec = self.sb.run_tool("scancode", "tools",
                               ["scancode", "--license", "--copyright", "--info", "--classify", "--summary",
                                "--license-clarity-score", "-n", str(self.deep.get("cpus", 2)), "--timeout", "120", *ign,
                                "--json", "/out/scancode.json", "/src"],
                               mounts=self.src_mount + [(outdir, "/out", "rw")], workdir="/tmp",
                               env={"SCANCODE_TEMP": "/tmp/sc"},
                               timeout=int(self.deep.get("scancode_timeout_seconds", 3600)), ok_codes=(0, 1))
        data = jload(read_text(os.path.join(outdir, "scancode.json"), 512 << 20)) or {}
        self.put("scancode", {**brief(rec), "full_report": "deep/scancode/scancode.json", **_scancode(data)})

    # ---------------------------------------------------------------- scc
    def scc(self) -> None:
        if not self.on("scc"):
            return
        rec = self.sb.run_tool("scc", "tools", ["scc", "--format", "json", "--no-cocomo", "--exclude-dir", ".git,node_modules,vendor", "/src"],
                               mounts=self.src_mount, workdir="/tmp", timeout=600)
        data = jload(raw(self.run, rec)) or []
        langs = [{"language": x.get("Name"), "files": x.get("Count"), "code": x.get("Code"), "comment": x.get("Comment"),
                  "complexity": x.get("Complexity")} for x in data if isinstance(x, dict)]
        self.put("scc", {**brief(rec), "languages": sorted(langs, key=lambda x: -(x["code"] or 0))[:20],
                         "total_code_lines": sum(x["code"] or 0 for x in langs)})


# -------------------------------------------------------------------- registry URLs

def _artifact_url(eco: str, name: str, ver: str) -> str | None:
    if eco == "npm":
        m = http_request(f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@').replace('/', '%2F')}/{urllib.parse.quote(ver)}",
                         timeout=60)
        return (m.get("dist") or {}).get("tarball")
    if eco == "PyPI":
        m = http_request(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/{urllib.parse.quote(ver)}/json", timeout=60)
        files = m.get("urls") or []
        f = next((x for x in files if x.get("packagetype") == "sdist"), None) or next(
            (x for x in files if x.get("filename", "").endswith("-none-any.whl")), None) or (files[0] if files else None)
        return f.get("url") if f else None
    if eco == "crates.io":
        return f"https://static.crates.io/crates/{name}/{name}-{ver}.crate"
    return None


# -------------------------------------------------------------------- summarisers

def _leaks(data) -> list:
    out = []
    for x in data or []:
        if isinstance(x, dict):
            out.append({k: x.get(k) for k in ("RuleID", "File", "StartLine", "Commit", "Date", "Author", "Description", "Entropy")
                        if x.get(k) not in (None, "")})
    return out[:300]


def _grype(data, dev: dict | None = None) -> dict:
    if not isinstance(data, dict):
        return {"matches": []}
    dev = dev or {}
    ms = []
    for m in data.get("matches") or []:
        v, a = m.get("vulnerability") or {}, m.get("artifact") or {}
        ms.append({"id": v.get("id"), "severity": v.get("severity"), "package": a.get("name"), "version": a.get("version"),
                   "type": a.get("type"), "fix": ((v.get("fix") or {}).get("versions") or [])[:3],
                   "fix_state": (v.get("fix") or {}).get("state"),
                   "epss": ((v.get("epss") or [{}])[0] or {}).get("epss") if isinstance(v.get("epss"), list) else None,
                   "kev": bool(v.get("knownExploited")),
                   "related": [r.get("id") for r in m.get("relatedVulnerabilities") or []][:3],
                   "locations": [loc.get("path") for loc in a.get("locations") or []][:3],
                   "dev_only": dev.get((a.get("name"), a.get("version")))})
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Negligible": 4, "Unknown": 5}
    ms.sort(key=lambda x: (bool(x["dev_only"]), order.get(x["severity"], 6), x["package"] or ""))
    runtime = [m for m in ms if not m["dev_only"]]
    return {"match_count": len(ms), "by_severity": dict(Counter(m["severity"] for m in ms)),
            "runtime_match_count": len(runtime), "runtime_by_severity": dict(Counter(m["severity"] for m in runtime)),
            "matches": ms[:400], "note": "dev_only=true: only in development dependencies (run by maintainers and CI, not shipped)."}


def _govuln(text: str) -> dict:
    osv, called, imported = {}, {}, set()
    for obj in jsonl_stream(text):
        if "osv" in obj:
            o = obj["osv"]
            osv[o.get("id")] = {"summary": o.get("summary"), "aliases": o.get("aliases")}
        f = obj.get("finding")
        if f:
            trace = f.get("trace") or []
            fn = trace[0].get("function") if trace else None
            if fn:
                called.setdefault(f.get("osv"), []).append(" <- ".join(
                    f"{t.get('package', '')}.{t.get('function', '')}" for t in trace[:4]))
            else:
                imported.add(f.get("osv"))
    return {"reachable": [{"id": k, **osv.get(k, {}), "example_traces": sorted(set(v))[:3]} for k, v in called.items()],
            "imported_or_required_but_not_called": sorted(i for i in imported - set(called) if i)[:200]}


def jsonl_stream(text: str):
    dec, i, n = json.JSONDecoder(), 0, len(text)
    while i < n:
        j = text.find("{", i)
        if j < 0:
            break
        try:
            obj, end = dec.raw_decode(text, j)
            yield obj
            i = end
        except ValueError:
            i = j + 1


def _mal(data) -> dict:
    files = []
    for path, f in ((data or {}).get("Files") or {}).items():
        beh = f.get("Behaviors") or []
        files.append({"path": path, "risk": f.get("RiskLevel"), "risk_score": f.get("RiskScore"),
                      "behaviors": [{"id": b.get("ID"), "risk": b.get("RiskLevel"), "description": b.get("Description"),
                                     "match": (b.get("MatchStrings") or [])[:3]} for b in beh
                                    if (b.get("RiskScore") or 0) >= 2][:25]})
    files.sort(key=lambda x: -(x["risk_score"] or 0))
    beh = Counter(b["id"] for f in files for b in f["behaviors"])
    high = [f for f in files if (f["risk_score"] or 0) >= 3]
    return {"files_flagged": len(files), "by_risk": dict(Counter(f["risk"] for f in files)),
            "medium_behaviours_seen": dict(beh.most_common(40)),
            "high_or_critical_files": high[:120], "note": "MEDIUM behaviours are listed only as counts; HIGH/CRITICAL files in full."}


def _maldiff(data) -> dict:
    d = (data or {}).get("Diff") or {}
    out = {}
    for k in ("Added", "Removed", "Modified"):
        items = []
        for path, f in (d.get(k) or {}).items():
            beh = f.get("Behaviors") or []
            if k == "Modified" and not beh and f.get("RiskLevel") == f.get("PreviousRiskLevel"):
                continue  # content changed, capabilities did not
            items.append({"path": f.get("Path") or path, "risk": f.get("RiskLevel"), "previous_path": f.get("PreviousRelPath"),
                          "previous_risk": f.get("PreviousRiskLevel"),
                          "behaviors": [{"id": b.get("ID"), "risk": b.get("RiskLevel"), "description": b.get("Description"),
                                         "diff": b.get("DiffAdded") and "added" or (b.get("DiffRemoved") and "removed") or None}
                                        for b in beh][:30]})
        out[k.lower()] = items[:150]
    out["new_behaviors"] = sorted({(b["id"], b["risk"]) for k in ("added", "modified") for it in out.get(k, [])
                                   for b in it["behaviors"] if b.get("diff") == "added" or k == "added"})[:150]
    out["new_behaviors"] = [{"id": i, "risk": r} for i, r in out["new_behaviors"]]
    return out


def _capa(data) -> dict:
    if not isinstance(data, dict):
        return {}
    rules = data.get("rules") or {}
    caps, attck = [], set()
    for name, r in rules.items():
        meta = r.get("meta") or {}
        if meta.get("lib"):
            continue
        caps.append(name)
        for a in meta.get("attack") or []:
            attck.add(f"{a.get('tactic')}::{a.get('technique')} {a.get('id')}")
    return {"capabilities": sorted(caps)[:150], "attack": sorted(attck)[:60],
            "format": ((data.get("meta") or {}).get("analysis") or {}).get("format")}


def _gd(data, whois: bool = False) -> dict:
    if isinstance(data, list):  # `verify`: one result per dependency
        deps = []
        errs: Counter = Counter()
        for x in data:
            r = (x or {}).get("result") or {}
            hits = {k: v for k, v in (r.get("results") or {}).items() if v}
            for k in (r.get("errors") or {}):
                errs[k] += 1
            if hits:
                deps.append({"dependency": x.get("dependency"), "version": x.get("version"), "issues": r.get("issues"),
                             "rules_hit": {k: (v if isinstance(v, str) else v[:5] if isinstance(v, list) else v) for k, v in hits.items()}})
        return {"dependencies_checked": len(data), "dependencies_with_hits": deps[:200],
                "rules_that_could_not_run": dict(errs),
                "note": ("Email-domain rules ran through the sandbox's WHOIS lane (TCP 43 to whois.* servers only)."
                         if whois else
                         "Email-domain rules need WHOIS, which was turned off (deep.guarddog_whois); they are reported as errors.")}
    if not isinstance(data, dict):
        return {"issues": None}
    results = data.get("results") or {}
    hits = {}
    for rule, v in results.items():
        if v:
            hits[rule] = v if isinstance(v, str) else (v[:15] if isinstance(v, list) else v)
    out = {"issues": data.get("issues"), "rules_hit": hits}
    if data.get("errors"):
        out["errors"] = {k: str(v)[:200] for k, v in list(data["errors"].items())[:10]}
    # verify output: list of {dependency, version, result}
    return out


def _zizmor(data) -> dict:
    items = data if isinstance(data, list) else (data or {}).get("findings") or []
    out = []
    for f in items:
        if not isinstance(f, dict):
            continue
        loc = ((f.get("locations") or [{}])[0] or {})
        sym = (loc.get("symbolic") or {})
        lk = ((sym.get("key") or {}).get("Local") or {})
        key = (lk.get("given_path") or lk.get("verbatim_path") or str(sym.get("key"))[:120]).removeprefix("/src/")
        conc = (loc.get("concrete") or {}).get("location") or {}
        out.append({"ident": f.get("ident"), "severity": (f.get("determinations") or {}).get("severity"),
                    "confidence": (f.get("determinations") or {}).get("confidence"), "desc": f.get("desc"),
                    "file": key, "line": ((conc.get("start_point") or {}).get("row") or 0) + 1})
    sev = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3, "Unknown": 4}
    out.sort(key=lambda x: sev.get(x["severity"], 5))
    return {"finding_count": len(out), "by_severity": dict(Counter(x["severity"] for x in out)), "findings": out[:200]}


def _poutine(data) -> dict:
    if not isinstance(data, dict):
        return {}
    rules = data.get("rules") or {}
    fs = []
    for f in data.get("findings") or []:
        meta = f.get("meta") or {}
        r = rules.get(f.get("rule_id")) or {}
        fs.append({"rule": f.get("rule_id"), "level": r.get("level"), "title": r.get("title"), "path": meta.get("path"),
                   "line": meta.get("line"), "job": meta.get("job"), "details": str(meta.get("details") or "")[:200]})
    return {"finding_count": len(fs), "findings": fs[:200]}


def _opengrep(data) -> dict:
    if not isinstance(data, dict):
        return {}
    rs = []
    for r in data.get("results") or []:
        ex = r.get("extra") or {}
        rs.append({"rule": r.get("check_id", "").split(".")[-1], "rule_full": r.get("check_id"), "path": (r.get("path") or "").removeprefix("/src/"),
                   "line": (r.get("start") or {}).get("line"), "severity": ex.get("severity"), "message": (ex.get("message") or "")[:240],
                   "cwe": ((ex.get("metadata") or {}).get("cwe") or [None])[:2]})
    rs.sort(key=lambda x: (x["severity"] != "ERROR", x["path"]))
    return {"result_count": len(rs), "by_rule": dict(Counter(r["rule"] for r in rs).most_common(30)), "results": rs[:300],
            "errors": len(data.get("errors") or [])}


def _scancode(data: dict) -> dict:
    files = data.get("files") or []
    exprs: Counter = Counter()
    per_file = []
    holders: Counter = Counter()
    for f in files:
        if f.get("type") != "file":
            continue
        e = f.get("detected_license_expression_spdx") or f.get("detected_license_expression")
        if e:
            exprs[e] += 1
            per_file.append({"path": (f.get("path") or "").split("/", 1)[-1], "license": e,
                             "is_legal": f.get("is_legal"), "is_key_file": f.get("is_key_file")})
        for h in f.get("holders") or []:
            holders[h.get("holder")] += 1
    summ = data.get("summary") or {}
    decl = summ.get("declared_license_expression")
    unusual = [p for p in per_file if decl and p["license"] and p["license"].lower() != str(decl).lower()]
    return {"declared_license": decl, "license_clarity_score": (summ.get("license_clarity_score") or {}).get("score"),
            "license_expressions": dict(exprs.most_common(40)), "files_with_other_licenses": unusual[:200],
            "copyright_holders": dict(holders.most_common(25)), "files_scanned": len(files)}


@main_guard
def main() -> None:
    run = run_from_argv(__doc__)
    cfg = load_config()
    eng = detect_engine(cfg)
    if not eng.get("ok"):
        run.write("deep_scan.json", {"status": "engine_unavailable", "engine": eng})
        log(f"deep_scan: no container engine ({eng.get('error')})")
        return
    sb = Sandbox(run, cfg, eng)
    d = Deep(run, cfg, sb)
    errors = []

    def step(label, fn, *a):
        try:
            return fn(*a)
        except Exception as e:  # noqa: BLE001
            errors.append(f"{label}: {type(e).__name__}: {e}"[:400])
            log(f"deep_scan: {label} failed: {e}")
            return None
    try:
        repo = step("full clone", d.full_clone) if d.on("full_clone") else None
        for label, fn, args in [("betterleaks", d.secrets, (repo,)), ("sigverify", d.sigverify, (repo,)),
                                ("syft/grype", d.sbom_and_grype, ()), ("govulncheck", d.govulncheck, ()),
                                ("malcontent", d.malcontent, ()), ("capa", d.capa, ()), ("guarddog", d.guarddog, ()),
                                ("ci", d.ci, ()), ("opengrep", d.opengrep, ()), ("scancode", d.scancode, ()), ("scc", d.scc, ())]:
            step(label, fn, *args)
    finally:
        sb.cleanup(volumes=True)
    images = {k: v["ref"] for k, v in sb.image_report().items()}
    run.write("deep_scan.json", {"status": "ok", "engine": {k: eng.get(k) for k in ("engine", "version", "arch")},
                                 "images": images, **d.out, "errors": errors, "sandbox_runs": sb.log,
                                 "notes": "Every tool ran in a fresh read-only, capability-free container as an unprivileged "
                                          "user; network was off unless the tool needed its own data, and then limited to "
                                          "an allowlist. Project suppression files and inline ignore comments were disabled."})
    log(f"deep_scan: {len(d.out['tools'])} tools, {len(errors)} errors")


if __name__ == "__main__":
    main()
