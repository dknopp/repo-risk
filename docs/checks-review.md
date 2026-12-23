# Checks review: what repo-risk builds itself vs. what OSS already does

Reviewed 2026-12-22 against commit `3b1b6f4` (branch `pytools-adopt`). File paths are the
pre-restructure ones under `scripts/`; they may since have moved into packages.

## Governing principle (decided by the user, 2026-12-22)

1. **No hand-written code that an open-source tool already does.** Where a maintained OSS tool
   covers a check, repo-risk calls the tool and keeps only glue: running it, normalising its
   output, and passing it to the subagents and the scorer. There are no regex or parser
   fallbacks: a tool that is missing or fails makes the check *unassessable*, never clean.
   Hand-written detection logic stays only where no maintained tool covers it.
2. **Lite vs deep is about cost and isolation, not hand-written vs OSS.**
   - **Lite** = the quick checks that run nothing from the target: API lookups, git
     metadata, and static tools that only read files (zizmor, osv-scanner, YARA-X, …), run on
     the host.
   - **Deep** = the long checks, and anything that must run in the container sandbox: package
     managers that resolve or download (their resolver code runs), scanners that download
     packages, slow whole-tree scanners (ScanCode, full-history secrets), and Linux-only tools
     (malcontent, GuardDog with semgrep, capa).
3. **Tools are pinned and integrity-checked.** Tools on PyPI go into `pyproject.toml` with an
   exact pin and are hash-locked in `uv.lock` (as zizmor is). Tools that are only released as
   binaries need a pinned download checked against a recorded SHA-256, the pattern
   `Containerfile.tools` already uses (see "Tool delivery" below).
4. **Never execute the target's code** (unchanged): a tool qualifies only in a mode that reads
   files or queries a service. Tools that resolve by running build logic (Maven, Gradle,
   `setup.py`) don't qualify.

*Superseded:* the first pass assumed lite mode must stay stdlib-only and recommended "wrap
with fallback". The per-check tables below still show that first pass, and the
**Decisions** table re-rates every check under the principle above.

## Risk areas (from `scripts/score.py`)

R1 supply chain · R2 malicious commits · R3 malware · R4 stability · R5 license ·
R6 reputation · R7 published vulnerabilities · R8 contributor governance.

## Tools the project already uses

| Where | Tool | Use |
|---|---|---|
| Lite, optional on host | osv-scanner, guarddog, malcontent, betterleaks/gitleaks/trufflehog, repo-forensics | `scanners.py`, `forensics_adapter.py` |
| Lite, as web APIs | OSV.dev, GitHub Advisory DB, deps.dev, OpenSSF Scorecard API, CISA KEV, FIRST EPSS, endoflife.date, Software Heritage, Socket (key) | `intel`, `packages`, `licenses`, `health`, `history_tags` |
| Deep, in container | syft, grype, govulncheck, betterleaks, malcontent, capa, guarddog, zizmor, poutine, opengrep (+ opengrep-rules), ScanCode, scc, pypi-attestations, `npm audit signatures` | `deep_scan.py`, `deep_code.py`, `resolve*.py` |

**Duplication inside the project.** In deep mode the lite collectors still run first
(the deep plan that `repo_risk.pipeline.collect` derives from the registry), so `workflows.py` runs next to zizmor and poutine,
`lockfiles.py` next to syft, and the license-file regexes in `licenses.py` next to ScanCode.
`_guarddog_ecosystems` exists twice (`scanners.py:96`, `deep_code.py:143`), and guarddog and
malcontent each have two runners.

---

## Per-check tables

Line counts are whole-file lines (`wc -l`). "Custom logic" estimates the part that does
detection work, leaving out imports, docstrings and I/O glue.

### `inventory.py`: source-tree leads (R3, R2)

| | |
|---|---|
| Detects | 18 regex families (decode→eval, curl\|sh, encoded PowerShell, `_0x` obfuscation, long base64/hex, exfil endpoints, credential paths, env harvesting, process spawn, persistence, anti-analysis, AI-agent CLI abuse, mining, install-time network), hidden/bidi Unicode, binaries by magic bytes, install-hook files, AI agent instruction files (`CLAUDE.md`, `.cursorrules`, `.mcp.json`, …) |
| Size | 319 lines, about 200 custom |
| OSS candidate | **malcontent** (Apache-2.0, 14k+ YARA rules; Linux/macOS only, deep already runs it); **GuardDog** source rules (Apache-2.0, needs semgrep; deep already runs it); **YARA-X** (BSD-3, Windows builds) could run the same YARA rules in lite |
| Coverage gap | The regexes are a small subset of malcontent's rules. Nothing upstream covers the agent-file list, hidden-Unicode reporting or the lead format the subagent expects |
| Recommendation | **Keep** in lite (zero-dep lead generator for the subagent). In deep, label it as a pre-filter and let malcontent/guarddog carry the weight. Optional later: YARA-X on Windows running malcontent's rule pack |

### `lockfiles.py`: dependency inventory (R1, feeds R5, R7)

| | |
|---|---|
| Detects | Parses package-lock (v1–v3), yarn.lock, pnpm-lock, Cargo/poetry/uv TOML locks, requirements, Pipfile.lock, go.mod/go.sum, Gemfile.lock, composer.lock, NuGet lock, Gradle lock, pom.xml, pubspec.lock, plus manifests for unresolved ranges |
| Size | 508 lines, about 400 custom parsers |
| OSS candidate | **osv-scanner** (Apache-2.0, Go, official Windows binaries) built on **OSV-Scalibr** (v0.4.5, Mar 2026), with many more extractors (bun.lock, pylock.toml, conan, mix, …). Static parsing, no package manager run. **syft** (Apache-2.0, Windows binary) already makes SBOMs in deep |
| Coverage gap | Hand-written parsers will lag new lockfile formats and edge cases (yarn berry, pnpm v9, workspaces). A missed dependency silently weakens R1, R5 and R7 |
| Note | osv-scanner can also resolve **Maven `pom.xml` and `requirements.txt` transitively through deps.dev** without running Maven. That fills the gap `resolve.py` documents ("Maven/Gradle are not resolved"). Confirm the current flag names (`--offline`, the no-resolve option, JSON listing all packages) before wiring it in |
| Recommendation | **Wrap.** Deep: take the inventory from the syft SBOM that is already produced. Lite: use osv-scanner's package list when it is installed, and keep the stdlib parsers as the fallback, frozen and not extended |

### `workflows.py`: GitHub Actions risk (R2, R3)

| | |
|---|---|
| Detects | `pull_request_target`/`workflow_run` triggers, untrusted PR checkout in privileged context, `${{ github.event.* }}` injection in `run:`, tag-pinned actions, broad permissions, self-hosted runners, cache in privileged workflows, publish steps |
| Size | 201 lines, about 150 custom, all line-based regex (no YAML model) |
| OSS candidate | **zizmor** (MIT, Rust, 30+ audits incl. template-injection, dangerous-triggers, unpinned-uses, excessive-permissions, cache-poisoning, artipacked, impostor-commit). Offline with `--offline`, official Windows release zips and PyPI wheels, no deps. Already in deep. **poutine** (Apache-2.0) also in deep. **actionlint** (MIT) is mainly a correctness linter, and its shellcheck integration can't run on Windows without extras |
| Coverage gap | Every pattern here is a zizmor audit, and zizmor parses the YAML and expressions properly. Regex misses multi-line `run:` blocks, reusable workflows and composite actions |
| Recommendation | **Replace.** Run `zizmor --offline --format json` from lite when installed (with project config disabled, as deep does), and stop running `workflows.py` in deep. Keep a ~30-line fallback that only lists workflow files and publish steps if zizmor is absent |

### `history.py` + `history_tags.py`: commit and tag forensics (R2)

| | |
|---|---|
| Detects | Commits touching build/CI/install/registry/governance/`.gitattributes`/agent files; signing regressions; author≠committer, future dates, backdated commits; first-time authors on sensitive paths; tags on no branch; tags or default branch rewritten since Software Heritage archived them; force pushes from GitHub's activity API; saves diffs for the subagent |
| Size | 499 + 181 lines, about 450 custom |
| OSS candidate | **gitxray** (AGPL-3.0, Python) has overlapping contributor/commit anomalies (signature/key oddities, date anomalies). **Scorecard** covers branch protection and signed releases only. No maintained tool does the Software Heritage tag comparison or sensitive-path triage |
| Coverage gap | gitxray covers part of the metadata anomalies, and its AGPL license is fine for running it as a separate tool but not for copying code |
| Recommendation | **Keep.** This is repo-risk's distinctive layer. Optional later: run gitxray as an extra source the way `forensics_adapter` runs repo-forensics |

### `health.py`: stability and governance (R4)

| | |
|---|---|
| Detects | Repo metadata, **Scorecard API** (already used), release cadence, commit activity windows, bus factor, issue responsiveness, funding, SECURITY.md, endoflife.date, the "xz precondition" composite |
| Size | 340 lines, about 220 custom |
| OSS candidate | **OpenSSF Scorecard** (Apache-2.0, already consumed. The weekly API omits CI-Tests, Contributors and Dependency-Update-Tool). **CHAOSS GrimoireLab/Augur** compute bus factor and responsiveness, but they are server stacks, far too heavy here |
| Coverage gap | None of these computes the xz-style composite |
| Recommendation | **Keep.** Already wraps the right tool. Optional: run the Scorecard CLI in deep (GitHub token needed) for repos missing from the weekly scan |

### `intel.py`: vulnerabilities and known malware (R7, R3, R1)

| | |
|---|---|
| Detects | OSV batch queries for every dependency and own package, OSV `MAL-` records, GHSA reviewed + malware advisories, the repo's own advisories, CISA KEV, FIRST EPSS, optional Socket; CVSS 3 base score computed from the vector |
| Size | 507 lines, about 300 glue, about 30 for the CVSS calculator |
| OSS candidate | **osv-scanner** does the OSV part for lockfiles. It does not do GHSA malware, own-package queries, KEV or EPSS. CVSS: the `cvss` PyPI library (LGPL-3.0), but that is a dependency |
| Coverage gap | Mostly API glue around the right sources already |
| Recommendation | **Keep.** Small cleanup: prefer the numeric score GHSA already returns before computing CVSS locally |

### `licenses.py`: license classification (R5)

| | |
|---|---|
| Detects | Dependency licenses from deps.dev (already OSS data); project license from GitHub's detection (licensee under the hood), 20 regex "file signs", and manifests; a ~60-pattern regex table mapping SPDX IDs to 7 commercial-use buckets |
| Size | 314 lines, about 120 custom (table, file signs, expression classifier) |
| OSS candidate | **ScanCode LicenseDB** (`scancode-licensedb.aboutcode.org/index.json`, data CC-BY-4.0): 2,000+ curated licenses, each with a `category` (Permissive, Copyleft, Copyleft Limited, Source-available, Non-Commercial, Commercial, Proprietary Free, Public Domain, …). **ScanCode Toolkit** (already in deep) for file detection; **askalono** (Apache-2.0, Rust, Windows binary) as a light lite-mode detector |
| Coverage gap | The regex table is hand-curated and silently returns `unknown` for anything it misses. LicenseDB has no "network copyleft" bucket (AGPL is plain Copyleft), so a small override list is still needed |
| Recommendation | **Wrap.** Vendor a pinned LicenseDB category snapshot (JSON data, stays stdlib), map categories to the 7 buckets, keep overrides for AGPL/SSPL/BUSL/Commons Clause. In deep, take project-file licenses from ScanCode and drop `FILE_SIGNS` there |

### `packages.py`: own packages and deps.dev graphs (R1)

| | |
|---|---|
| Detects | Packages this repo publishes (deps.dev links + manifest candidates, cross-checked against registry repo URLs), deps.dev project data, resolved graphs for lock-less repos |
| Size | 267 lines, about 120 custom (mostly matching and normalising repo URLs) |
| OSS candidate | Already **deps.dev**. ecosyste.ms has a similar repo→package API but adds nothing deps.dev lacks |
| Recommendation | **Keep** (thin glue over the right service) |

### `releases.py` + `release_artifacts.py`: registry and artifact forensics (R2, R3)

| | |
|---|---|
| Detects | Per-version publisher changes, provenance present then missing, install scripts or new deps added in a patch release, versions with no tag, gitHead on no branch, yanks and bursts, and the **published artifact compared file-by-file with the tagged git tree** via blob ids |
| Size | 458 + 335 lines, about 550 custom |
| OSS candidate | **OSS Rebuild** (Google, Apache-2.0): SLSA build attestations for popular PyPI/npm/crates.io packages, read with its Go CLI. *Consuming* its attestations runs nothing locally (Google does the rebuild). **diffoscope** (GPL-3) only diffs, Linux only. **Socket** has publisher-change alerts but is commercial. Provenance checks are already delegated to `npm audit signatures` and pypi-attestations in deep |
| Coverage gap | OSS Rebuild covers only the most popular packages and proves "rebuildable", not "no install script added in a patch". Nothing open covers the publisher-history and patch-diff signals |
| Recommendation | **Keep**, and **add** an OSS Rebuild lookup as a strong positive or negative signal for covered packages |

### `contributors.py`: governance signals (R8)

| | |
|---|---|
| Detects | Account age at first contribution, public footprint, outside activity, signing keys, org membership, what each account changed, deleted accounts; deliberately no bios/emails/locations |
| Size | 211 lines, about 140 custom |
| OSS candidate | **gitxray** (AGPL-3.0) overlaps heavily but collects much more personal data (emails, locations, associations), which the data-minimisation rule forbids |
| Recommendation | **Keep** (the narrower scope is the point) |

### `reputation.py`: online reports (R6)

| | |
|---|---|
| Detects | Hacker News (Algolia), Stack Exchange, in-repo issue search for concern terms, optional Brave |
| Size | 218 lines, about 100 custom |
| OSS candidate | None. This is API glue by nature |
| Recommendation | **Keep** |

### `scanners.py` (lite) and `forensics_adapter.py`: optional external tools (R1, R3, R7)

| | |
|---|---|
| Detects | Runs osv-scanner, guarddog, malcontent and secret scanners if installed; runs repo-forensics (PolyForm **Noncommercial**) if installed |
| Size | 212 + 169 lines, all wrapper code |
| OSS candidate | They *are* the wrappers |
| Recommendation | **Keep**, and make this the one home for host-tool runners: add zizmor and osv-scanner package listing here, and share the guarddog/malcontent runner and ecosystem detection with `deep_code.py` instead of keeping two copies. Keep repo-forensics strictly optional and say in the report that its license bars commercial use |

### Deep mode: `deep_scan.py`, `deep_code.py`, `deep_summaries.py` (R1, R2, R3, R7)

| | |
|---|---|
| Detects | Orchestrates the container tools listed above, plus a full clone for history secrets |
| Size | 547 + 350 + 418 lines. The summarisers (about 350) are bespoke per tool |
| OSS candidate | Already all OSS. Several tools emit **SARIF** (zizmor, opengrep, poutine, betterleaks), so one SARIF summariser could replace about 4 bespoke ones. Also `sigverify` (custom, 169 lines in `container/inner/`): `git verify-commit` is already its engine; sequoia-git (LGPL) and gitsign only cover narrower cases |
| Recommendation | **Keep**, with one consolidation: a shared SARIF reader (about 100 lines saved). Keep sigverify; its key→owner mapping is the point |

### Deep mode: `resolve.py`, `resolve_consumers.py`, `container/inner/wheel_meta.py` (R1, R7)

| | |
|---|---|
| Detects | Missing lockfiles generated with npm/uv/go/cargo in no-script modes; consumer trees of own published packages; npm signatures; PEP 740 attestations; wheel `dist-info` extraction for SBOM tools |
| Size | 451 + 246 + 92 lines, mostly orchestration of package managers |
| OSS candidate | The resolvers themselves are the OSS tools. **osv-scanner's deps.dev-backed transitive resolution** could cover Maven and requirements.txt without running build logic (see lockfiles) |
| Recommendation | **Keep**, and **add** osv-scanner resolution for Maven, now the uncovered ecosystem |

### Plumbing: `extract.py`, `container/egress_proxy.py`, `sandbox.py`, `acquire.py`

| File | OSS candidate | Recommendation |
|---|---|---|
| `extract.py` (152) safe tar/zip extraction | Python 3.12+ `tarfile` **`filter="data"`** (stdlib) refuses links, devices, absolute and traversal paths, and strips exec bits. Zip has no equivalent | **Wrap**: use the `data` filter for tar and keep the Windows reserved-name, length and zip logic (about 40 lines saved) |
| `egress_proxy.py` (320) allowlist CONNECT proxy + WHOIS lane | **smokescreen** (Stripe, MIT, Go) does allowlisted CONNECT with logging; squid/tinyproxy are heavier | **Keep**: small, auditable, stdlib, and the WHOIS SOCKS lane has no off-the-shelf equivalent |
| `sandbox.py` (542) | Nothing comparable that enforces this hardening on Podman and Docker on Windows | **Keep** |
| `acquire.py` (212) | n/a (hardened fetch and clone) | **Keep** |
| `score.py`, `report.py` | n/a (the product's own logic) | **Keep** |

---

## Ranked: best replacements

Ranked by risk reduced first, then lines saved.

1. **`workflows.py` → zizmor (offline) in both modes.** About 170 lines retired. Biggest
   accuracy gain: zizmor models YAML and expressions where the regex can't, and it is already
   pinned in deep. Windows binaries exist, so lite can use it.
2. **`lockfiles.py` → syft SBOM (deep) / osv-scanner package list (lite, when installed).**
   About 400 lines frozen as a fallback, not maintained. Fewer missed dependencies means
   better R1, R5 and R7 at once.
3. **Maven/Gradle coverage via osv-scanner's deps.dev resolution.** No lines saved; closes the
   one ecosystem the project currently can't resolve, without running build logic.
4. **License buckets → ScanCode LicenseDB categories** (vendored JSON) + ScanCode file
   detection in deep. About 80 lines; removes silent `unknown` classifications.
5. **One copy of the host-tool runners** (`scanners.py` / `deep_code.py`) and **a shared SARIF
   summariser.** About 150 lines, internal only.
6. **`extract.py` → `tarfile` data filter.** About 40 lines; hands path-safety for tar to stdlib.
7. **Add OSS Rebuild attestations** as release evidence. Adds code, but gives an independent
   artifact-vs-source check for popular packages.

Kept as distinctive (no OSS equivalent worth adopting): history/tag forensics, release and
publisher forensics, contributors, reputation, health's xz composite, inventory's agent-file
and hidden-Unicode leads, the sandbox and egress proxy, scoring.

## Decisions

Re-rated under the governing principle. "Mode" is where the check belongs under the new
lite/deep split. **Decided** rows are the user's decisions; the rest are proposals still to
confirm.

| Check | Under the principle | Mode | Status |
|---|---|---|---|
| workflows | **Replace** with zizmor (PyPI, hash-locked), `--offline` | lite | **Decided, implemented** |
| lockfiles | **Replace fully** with osv-scanner's package inventory (OSV-Scalibr). All ~15 parsers deleted, no fallback | lite | **Decided, implemented** (see "Decision detail: lockfiles") |
| Maven / requirements resolution | osv-scanner's deps.dev-backed transitive resolution (runs no build logic) | lite | **Implemented** with lockfiles (pom.xml → guava tree verified) |
| intel | **Replace** the dependency vulnerability lookup (OSV batch queries, `MAL-` hits) with the same osv-scanner run. Drop the CVSS calculator and use the scores OSV/GHSA/grype supply. KEV/EPSS: grype annotates both, otherwise keep the two feed lookups as glue. Keep API glue that no tool does: own-package queries, GHSA `type=malware`, the repo's own advisories, Socket | lite | Proposed |
| licenses | **Replace**: dependency licenses from `osv-scanner --licenses` (deps.dev data); classification from ScanCode LicenseDB categories (vendored data plus a few overrides: AGPL, SSPL, BUSL); project license from GitHub's API (licensee) in lite and ScanCode in deep; delete `FILE_SIGNS` and the regex table | lite + deep | Proposed |
| inventory | **Replace** the 18 malware regex families and magic-byte detection with **YARA-X** (BSD-3, on PyPI with Windows wheels) running a pinned public rule set (malcontent's rules or YARA Forge). Confirm the rule set covers hidden/bidi Unicode before deleting that check. The agent-instruction file list is configuration, not detection, so it stays | lite | Proposed: rule coverage to verify first |
| secrets | betterleaks on the current tree in lite; full-history scan stays in deep. Pinned binary, no longer "if installed" | lite + deep | Proposed |
| history + history_tags | Keep: no maintained tool does sensitive-path triage or the Software Heritage tag comparison (gitxray is partial, AGPL, collects personal data) | lite | Proposed keep |
| health | Keep: already consumes Scorecard; no light OSS tool computes bus factor, responsiveness or the xz composite | lite | Proposed keep |
| packages, reputation, contributors | Keep: API glue, no tool equivalent | lite | Proposed keep |
| releases + release_artifacts | Keep (publisher and patch-release signals and the blob-id artifact-vs-tag check have no OSS equivalent) and add an OSS Rebuild attestation lookup | lite | Proposed |
| scanners + forensics_adapter | Merge into one tool runner used by both modes. Tools are placed by cost and isolation, not by "installed or not" | — | Proposed |
| deep_scan / deep_code / deep_summaries | Keep as glue. One SARIF reader for the tools that emit SARIF. zizmor no longer runs twice (lite owns it) | deep | Proposed |
| resolve / resolve_consumers / wheel_meta | Keep: they call the package managers themselves, sandboxed | deep | Proposed keep |
| extract | **Replace** the tar logic with stdlib `tarfile` `filter="data"`; keep the zip and Windows path checks (no tool does those) | — | Proposed |
| egress_proxy | **Candidate:** smokescreen (Stripe, MIT) does allowlisted CONNECT with logging. The WHOIS lane for GuardDog has no equivalent: keep it, or turn GuardDog's WHOIS rules off | deep | Needs a decision |
| sigverify | Keep: `git verify-commit` does the cryptography; the key-to-owner mapping is the point | deep | Proposed keep |
| sandbox, acquire, score, report | Keep: repo-risk's own logic | — | Keep |

### Tool delivery (implemented 2026-12-22, uncommitted)

Binary-only tools (not on PyPI) are pinned in `config/host-tools.json` and installed by
`scripts/host_tools.py`. Tools on PyPI (zizmor, later YARA-X) stay in `uv.lock`.

- **Manifest:** one exact version per tool. For each of windows/linux/darwin × amd64/arm64 it
  records an HTTPS `github.com` URL, the exact size and the SHA-256. Hashes are taken from the
  release's own checksum file *and* the GitHub asset digest, which must agree. The loader
  refuses non-`https://github.com/` URLs and malformed hashes.
- **Install:** `ensure(name)` downloads once into `~/.repo-risk/tools/<name>/<version>/`
  (override with `REPO_RISK_TOOLS_DIR`). The size cap is the pinned size. The SHA-256 is
  checked *before* the file is moved into place, and a mismatch deletes it.
- **Every use:** the installed binary is re-hashed before it is returned. A binary changed
  after install is reinstalled, never run. An unsupported platform, failed download or failed
  hash raises `ToolError`, and the calling check becomes unassessable.
- **CLI:** `host_tools.py install [name…]` / `host_tools.py status`.
- **First pin: osv-scanner 2.7.1** (2026-11-09). 2.8.0/2.8.1 have no security fix relevant to
  scanning untrusted repos, 2.8.1 was hours old, and 2.7.1 itself confines untrusted project
  `.npmrc` reads. No OSV/GHSA advisory against osv-scanner.
- **Verified:** real install on Windows (3 s, `--version` reports 2.7.1 / osv-scalibr 0.5.3);
  an appended byte was detected and reinstalled; all six platform URLs resolve at the pinned
  sizes; 8 new unit tests (manifest rules, wrong hash leaves nothing, tamper → reinstall,
  intact → no download, unsupported platform → error). Nothing calls `ensure` yet: the
  lockfiles replacement is the first user.

**Platform rule:** every lite-mode tool must have pinned builds for Linux, Windows and macOS
(x64 and ARM); the manifest test enforces this. Tools without a Windows build (malcontent,
GuardDog via semgrep) run in the deep-mode container, which works on all three.

### Decision detail: zizmor (decided 2026-12-22)

The user decided to replace `workflows.py` with zizmor, add zizmor as a Python dependency,
always run it offline, and pin a known safe, stable version.

**Pinned version: `zizmor==1.33.1`.** Checked 2026-12-22 against PyPI and OSV:

- It is the latest stable release (PyPI, 2026-11-22), a month old by now, with a fix release
  (1.33.0 → 1.33.1) the same day and nothing since. It is also the version deep mode already
  pins in `container/Containerfile.tools`, so both modes run the same audits.
- License: MIT. PyPI ships `py3-none` wheels for win32, win_amd64 and win_arm64 plus Linux and
  macOS. The wheel holds only the compiled binary, with no Python dependencies.
- Known vulnerabilities: OSV lists one PyPI advisory, GHSA-f42p-wjw5-97qh (CVE-2026-102289,
  token printed in `--verbose` logs). It affects **1.27.0 only**, and `--offline` clears the
  token in any case.
- PyPI has **no PEP 740 attestation** for the 1.33.1 wheels (the integrity endpoint returns
  404), and zizmor's docs call the PyPI package community-maintained / best-effort. So the pin
  must be **hash-locked** (`uv.lock` / `--require-hashes`), not just a version, and moving to a
  new version needs the same review as a container image digest.

**How to run it** (same flags as deep, `deep_code.py` `ci_workflows`):
`zizmor --offline --no-config --no-ignores --persona auditor --format json <src>`.
`--no-config` and `--no-ignores` stop the project under review from suppressing findings.
Don't pass `-v`, and pass no token: the environment should carry no `GH_TOKEN`/`GITHUB_TOKEN`
(`--offline` overrides them anyway).

**Implemented 2026-12-22 (uncommitted, branch `pytools-adopt`)**, at the user's request in this
session, before the `scripts/` restructure:

1. `pyproject.toml`: `dependencies = ["zizmor==1.33.1"]` and `[tool.uv] no-build = true`.
   `uv.lock` records the sha256 of every 1.33.1 wheel and the sdist.
2. **Installed where the scripts run:** `SKILL.md` and `README.md` launch every script as
   `uv run --locked --no-dev --no-build --project "${CLAUDE_PLUGIN_ROOT}" python -I`, so uv
   builds the plugin's own venv from the lock on first use. `collect.py` already starts each
   collector with `sys.executable`, so collectors run in that venv too. `uv` is now a stated
   requirement.
3. **Hashes are enforced:** checked by copying `pyproject.toml` + `uv.lock` to a clean
   folder. `uv sync --locked` installed zizmor, and after one hash in the lock was altered the
   same sync was rejected with a hash mismatch.
4. `scripts/workflows.py` is now a zizmor runner (the regex detector is deleted). It uses only
   the `zizmor` beside `sys.executable`, never one on PATH, passes no variable that looks like
   a credential and sets `ZIZMOR_OFFLINE`, and runs
   `--offline --no-config --no-ignores --persona auditor --format json --no-progress`.
   `data/workflows.json` now holds `status`, `version`, `workflow_files`, `findings`,
   `by_severity`, `worst_severity` and the raw output path. A missing zizmor gives status
   `not installed` (unassessable), never clean. No regex fallback.
5. The agent instructions (`rr-code-malware`, `rr-commit-forensics`) describe the new fields.
   The tests run zizmor end to end on a pwn-request workflow (dangerous-triggers,
   template-injection and unpinned-uses found), plus the missing-zizmor and stripped-credential
   cases.
6. Checks: ruff and ruff format clean, 35 tests pass, pylint 10.00/10.

Still open: deep mode runs zizmor twice (the host collector, then the container copy in
`deep_code.ci_workflows`). It does no harm, but the container run could be dropped, or kept
for poutine only. In lite mode zizmor parses the untrusted YAML on the host. It never runs
it, so the no-execution rule holds.

### Decision detail: lockfiles (decided and implemented 2026-12-22, uncommitted)

- **`scripts/lockfiles.py`** now runs the pinned osv-scanner (`host_tools.ensure`) over the
  source tree and writes the same `data/dependencies.json`. All the hand-written lockfile and
  manifest-range parsers are deleted (about 400 lines). It still reads manifests as JSON/TOML,
  but only for the two things no tool reports: the project's own package names and its
  build/install hooks.
- **Safety flags:**
  - `--config <empty file of ours>`: tested. Without it, a project `osv-scanner.toml` with
    `PackageOverrides ignore = true` made `left-pad` vanish from the inventory.
  - `--no-ignore`: a `.gitignore` cannot hide a committed lockfile.
  - `--no-call-analysis=all`: Rust call analysis runs build scripts.
  - The usual vendor and `node_modules` folders are excluded.
  - osv-scanner unavailable or failed → `osv_scanner.status` not ok, and R1 is unassessable.
- **Deep mode:** `resolve.py` / `resolve_consumers.py` no longer parse the lockfiles they
  generate. They keep them, and one osv-scanner run (`--lockfile` each) inventories them.
  Go's own `go list -m -json` output is still recorded as reported.
- **`scanners.py`** no longer runs a PATH osv-scanner. That run had no config of ours, so the
  project's config applied.
- **Compared with the old parser on real projects:**
  - urllib3: identical (138/138 dependencies, same lockfile, own package and hooks).
  - axios: all 995 old dependencies found, plus 4 from a `bun.lock` the old parser couldn't
    read.
  - Maven `pom.xml` (guava) now resolves transitively in lite mode.
- **What osv-scanner does not report**, and where it now comes from:
  - `direct` is null for lockfile dependencies (deps.dev graph and Go module lists still set
    it).
  - **Install-script flags per dependency are gone from lite mode** (axios: the old parser
    listed 6). The agents now take them from GuardDog's install-script rules and Socket when
    available, and otherwise say it was not assessed. Closing this in lite mode means a tool
    or API that reports it: open question.
- **Tests:** the parser tests were replaced with report merging, missing tool → not installed,
  own packages and hooks, and a real osv-scanner run proving a project's config and
  `.gitignore` cannot hide a dependency. 42 tests pass, ruff and pylint 10/10.

### Follow-up: `dependencies` package and GuardDog deep-only (2026-12-22, uncommitted)

- **`scripts/lockfiles.py` is now the `scripts/dependencies/` package**, with collector name
  `dependencies`. It runs as `python -I scripts/dependencies <run>`, and `collect.py` runs a
  collector package's `__main__.py`. It writes the same `data/dependencies.json`: the old and
  new output are identical for axios and urllib3.
- **Two extension points:**
  - `InventorySource` (a Protocol; `OsvScanner` implements it) lists the dependencies.
    Another open-source extractor would be one new class. There are still no hand-written
    lockfile parsers.
  - Project-file readers are one function per file name, registered with `@reads("...")` in
    `dependencies/readers.py`. They cover what no tool reports: own published packages and
    build/install hooks. Supporting Maven's `pom.xml` means one new function. That reader
    would need an XML parser that refuses entities (`defusedxml` or an equivalent), because
    a pom.xml is untrusted input.
- **Data:** `PackageId` and `Sighting` value objects. `Inventory.add(package, sighting)`
  replaces the loose keyword flags. `ProjectFacts` holds own packages, hooks and parse
  errors.
- **GuardDog is deep-mode only.**
  - `scanners.py` no longer runs a host GuardDog, and the config key `scanners.guarddog` is
    gone.
  - The reasons: GuardDog unpacks every dependency (CVE-2026-22871, path traversal to RCE,
    and CVE-2026-22870, zip bomb, both from crafted packages), and its README supports only
    Docker on Windows.
  - Lite mode therefore has no per-dependency install-script check, and the agents say so.
- **Tests:** `tests/test_dependencies.py` covers the model, the report translation, each
  reader, the registry (a new file type needs only a reader; duplicate names are refused;
  malformed files become errors), the collector with a stub source, and the real
  osv-scanner through the package entry point. 56 tests pass, ruff is clean and pylint
  10/10.

## Sources

- osv-scanner releases: https://github.com/google/osv-scanner/releases · OSV-Scalibr: https://pkg.go.dev/github.com/google/osv-scalibr
- zizmor on PyPI: https://pypi.org/project/zizmor/ · advisory: https://github.com/zizmorcore/zizmor/security/advisories/GHSA-f42p-wjw5-97qh
- zizmor audits: https://docs.zizmor.sh/audits/ · install/offline: https://docs.zizmor.sh/installation/, https://docs.zizmor.sh/usage/
- OpenSSF Scorecard: https://github.com/ossf/scorecard
- deps.dev API v3: https://docs.deps.dev/api/v3/
- ScanCode LicenseDB: https://scancode-licensedb.aboutcode.org/help.html
- OSS Rebuild: https://github.com/google/oss-rebuild
- gitxray: https://github.com/kulkansecurity/gitxray
