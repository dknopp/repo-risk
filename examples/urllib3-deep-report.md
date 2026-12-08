# Repo risk assessment: urllib3/urllib3

Scanned `2.8.0` (latest release) at commit `b1d30ab61fe0` on 2026-12-08. Run data: `<run-dir>/urllib3`.

## Overall: **Moderate** (score 5.8/10, confidence High)

**License for commercial use: Commercial-friendly.** Project license `MIT` (permissive). 35 runtime dependencies have unknown licenses. This is not legal advice.

## Summary

## Summary

**Verdict:** urllib3 2.8.0 is rated **Moderate (5.8)** with **High** confidence. The main driver is a supply-chain issue outside urllib3's own code: its optional `brotli` extra still accepts a Brotli release with a critical, actively exploited decoder flaw (CVE-2026-111497).

**Use it?** Adopt, with these conditions:
- If you install `urllib3[brotli]`, require `brotli>=1.2.1` (CPython) or `brotlicffi>=1.2.1.0` (PyPy). If you can't, leave those packages out and urllib3 falls back to gzip/deflate.
- Pin to 2.8.0 or later, and make sure nothing in your dependency tree holds you on the unsupported 1.x line.
- Install only the exact PyPI name `urllib3`, with hash pinning.

**Top risks**
- **Supply chain (R1) / Reputation (R6):** The brotli extra's lower bound (`>=1.2.0`) allows the vulnerable decoder, which is listed in CISA KEV with EPSS 0.99998. urllib3 decodes server-controlled `br` responses with it, so a malicious or MITM'd server can reach the bug.
- **Published security issues (R7):** The release workflow uses `pypa/gh-action-pypi-publish` v1.14.2, which matches a critical advisory fixed in 1.14.3. This affects the publish path, not the library code, and the 2.8.0 artifacts verify against the repo.
- **Stability (R4):** Only 2.x receives security fixes. The bus factor is 2, though the project is org-owned with several long-standing maintainers.
- **Governance (R8):** Recently created accounts have contributed to redirect, Host-header and header-sanitising code. Only one minor change is in 2.8.0. Before upgrading past 2.8.0, have someone review PRs #5126, #5177, #5315 and #5316 by hand.
- **Reputation (R6):** Typosquat packages and an unaffiliated urllib3.com site trade on the name.

No hard gates fired. The two "artifact code not in tree" candidates were investigated: the file is the build-generated `_version.py` and is benign.

**License:** MIT, plus one vendored PSF-licensed file. Both allow commercial use as long as the notices are kept. The PySocks license (socks extra) was not confirmed. This is not legal advice.

**What we could not check:** The consumer SBOM catalogued no packages from the wheel, so Grype's clean result does not independently confirm that 2.8.0 is vulnerability-free; that rests on OSV/GHSA data. The repo-forensics tool was not installed, and the dependency trees of the optional extras were not resolved.

## Scorecard

| | Requirement | Rating | Score | Flagged | Top finding |
|---|---|---|---|---|---|
| R1 | Supply chain | Moderate | 5.8 | 4 | Optional 'brotli' extra lower bound still allows Brotli 1.2.0 / brotlicffi 1.2.0.1 (CVE-2026-111497, CISA KEV, EPSS 0.99998), and uv.lock pins those versions |
| R2 | Fraudulent / malicious commits | Low | 0.0 | 0 | – |
| R3 | Malware / spyware | Low | 0.0 | 0 | – |
| R4 | Project stability | Moderate | 3.0 | 3 | Only the 2.x line is supported; 1.x gets no security fixes |
| R5 | License commercial-friendliness | Low | 0.0 | 0 | – |
| R6 | Online reputation & reports | Moderate | 4.2 | 2 | HTTP2Shell (CVE-2026-111497): critical Brotli decoder RCE reachable through urllib3 when the optional brotli/brotlicffi extra is installed |
| R7 | Published security issues | Moderate | 4.0 | 1 | Release workflow uses pypa/gh-action-pypi-publish v1.14.2, which Grype matches to a critical advisory (GHSA-5xjx-3w67-w9x9, fixed in 1.14.3) |
| R8 | Contributor & maintainer governance | Low | 2.0 | 1 | Recently created accounts are contributing to security-relevant HTTP parsing and redirect code |

R5 is shown for completeness; it feeds the license verdict, not the security rating. R6 and R8 are capped below High.

## Findings (11)

### [MEDIUM] Optional 'brotli' extra lower bound still allows Brotli 1.2.0 / brotlicffi 1.2.0.1 (CVE-2026-111497, CISA KEV, EPSS 0.99998), and uv.lock pins those versions

R1 · Supply chain · confidence high · checkpoint `advisories`

GHSA-9v8h-qqgm-4m35 / PYSEC-2026-4322 / PYSEC-2026-4323 is an out-of-bounds write in the Brotli decoder. It is CVSS 9.8, listed in CISA KEV, has EPSS 0.99998, and is fixed in brotli 1.2.1 and brotlicffi 1.2.1.0. urllib3 has no required runtime dependencies. Brotli is only an optional extra, but when it is installed, urllib3 imports it (response.py:22-24) and BrotliDecoder decompresses server-controlled response bodies through brotli.Decompressor(). That makes the code path reachable from a malicious or MITM'd server. The extra's lower bound (>=1.2.0) still accepts the vulnerable release, and the repo's uv.lock pins brotli 1.2.0 and brotlicffi 1.2.0.1. A fresh install of urllib3[brotli] resolves to the fixed release, so the flaw is not in urllib3's own code. The risk is limited to environments that already have, or are held to, the old brotli version. The lockfile is only used for test/CI.

Evidence: ✓ `data/intel.json`; ✓ `data/dependencies.json`; ✓ `src/pyproject.toml:46`; ✓ `src/pyproject.toml:47`; ✓ `src/src/urllib3/response.py:218`; ✓ `src/src/urllib3/util/request.py:31`; ✓ <https://github.com/advisories/GHSA-9v8h-qqgm-4m35>

Recommendation: Consumers who install urllib3[brotli] should make sure brotli>=1.2.1 (CPython) or brotlicffi>=1.2.1.0 (PyPy) is installed. Upstream could raise the extra's floor to the fixed versions and refresh uv.lock.

### [MEDIUM] HTTP2Shell (CVE-2026-111497): critical Brotli decoder RCE reachable through urllib3 when the optional brotli/brotlicffi extra is installed

R6 · Online reputation & reports · confidence medium · checkpoint `reputation`

Aikido's post (23 Oct 2026) and HN discussion report a memory-safety flaw in Google's Brotli decoder (reported CVSS 9.2). urllib3 (and therefore requests) decodes 'Content-Encoding: br' responses whenever Brotli or brotlicffi is installed, so a malicious or MITM'd server could trigger the flaw. The bug is in Brotli, not urllib3 code. The fix is Brotli >= 1.2.1 or brotlicffi >= 1.2.1.0, and no urllib3 upgrade is listed. Aikido cites no confirmed exploitation in the wild as of 22 Oct 2026, though some social posts claim otherwise (unverified). This does not count against the maintainers' trustworthiness, but anyone deploying urllib3[brotli] is exposed.

Evidence: ✓ <https://www.aikido.dev/blog/python-packages-vulnerable-node2shell-brotli-cve-2026-111497>; ✓ <https://pentest-tools.com/network-vulnerability-scanning/http2shell-scanner>; ✓ <https://news.ycombinator.com/item?id=50218165>; ✓ `data/reputation.json`

Recommendation: If urllib3 is used with the brotli extra, make sure Brotli >= 1.2.1 / brotlicffi >= 1.2.1.0 is installed, or remove those packages so urllib3 falls back to gzip/deflate.

### [MEDIUM] Release workflow uses pypa/gh-action-pypi-publish v1.14.2, which Grype matches to a critical advisory (GHSA-5xjx-3w67-w9x9, fixed in 1.14.3)

R7 · Published security issues · confidence medium · checkpoint `sbom`

Only Grype reports this; intel.json (OSV/GHSA for package dependencies) does not cover GitHub Actions. The action runs in the tag-triggered publish job, which has id-token: write and contents: write, inside the 'publish' environment, so the advisory affects the release path rather than library runtime code. The action is pinned to a commit SHA, and the job runs only on tag pushes by maintainers, so outsiders cannot easily reach it. The 2.8.0 artifacts still verify against the repository (H-1/H-2). The advisory text was not available offline, so its exact impact on this workflow was not confirmed. Severity is medium, not critical.

Evidence: ✓ `data/deep_scan.json:859`; ✓ `data/deep_scan.json:861`; ✓ `src/.github/workflows/publish.yml:87`

Recommendation: Bump pypa/gh-action-pypi-publish to 1.14.3 or later, pinned by SHA, and read GHSA-5xjx-3w67-w9x9 to check whether earlier releases were affected.

### [LOW] Other vulnerable packages are in the uv.lock dev/test/docs groups, not shipped runtime dependencies

R1 · Supply chain · confidence high · checkpoint `advisories`

OSV matched 15 vulnerable lockfile entries: anyio, certifi, cryptography 2.3 and 49.0.0, filelock, h2, hpack, idna 2.8 and 3.13, pyopenssl 19.0.0, soupsieve, virtualenv, werkzeug, and brotli/brotlicffi (covered in A-1). The collector flagged them all as non-dev, but pyproject.toml declares no [project] dependencies. Apart from the optional extras, these come from [dependency-groups] (test, docs, and min-version tooling), so they are not installed with urllib3. The most severe are certifi's critical emSign CA issue (urllib3 never imports certifi), anyio's critical TLSStream IDNA issue (test-only), and virtualenv/filelock local issues (dev tooling). The h2 extra (>=4,<5) permits h2 4.3.0, which has GHSA-6hr6-w5qg-qmwg (duplicate Host header, medium, fixed in 4.4.1). urllib3's http2 module imports h2, but SECURITY.md marks http2 as experimental and out of scope. idna and pyopenssl are imported only lazily, in contrib/pyopenssl.py and util/url.py. Apart from brotli, none of these advisories is in CISA KEV or has EPSS above 0.1.

Evidence: ✓ `data/intel.json`; ✓ `data/dependencies.json`; ✓ `src/pyproject.toml:56`; ✓ `src/src/urllib3/http2/connection.py:9`

Recommendation: No action for consumers beyond keeping optional extras (h2, brotli) on current versions. Maintainers could refresh uv.lock to reduce CI exposure.

### [LOW] Test-only dependency hypercorn is pulled from a git fork branch instead of PyPI

R1 · Supply chain · confidence high · checkpoint `dependencies`

This is the only non-registry source. The fork belongs to the project's own GitHub organization, and the lockfile pins it to a specific commit, so this is not dependency confusion. It is used only in the test dependency-group, so it never reaches consumers. The residual risk is to maintainers and CI: anyone who re-locks follows a mutable branch name in a separately governed repository.

Evidence: ✓ `src/pyproject.toml:234`; ✓ `src/uv.lock:1012`

Recommendation: Consumers can ignore this. Maintainers could pin the fork with a tag or commit rev in pyproject, or move back to the PyPI release once the upstream changes land.

### [LOW] Release build installs its build tooling without hash pinning

R1 · Supply chain · confidence high · checkpoint `dependencies`

In the release job, `build` is pinned by version but not by hash, and `python -m build` then resolves the hatchling, hatch-vcs and setuptools-scm build backends from version ranges at release time. A compromised PyPI release of one of those backends inside the allowed range could change the built artifacts. Scorecard Pinned-Dependencies reports 0 of 3 pip commands hash-pinned. ci/deploy.sh is legacy: nothing in the repo references it, and publishing now goes through trusted publishing in publish.yml. Mitigating factors: all GitHub Actions are pinned to SHAs, provenance attestations are generated, and the backends are mainstream PyPA tools.

Evidence: ✓ `src/.github/workflows/publish.yml:35`; ✓ `src/pyproject.toml:4`; ✓ `src/ci/deploy.sh:5`; ✓ `data/packages.json`

Recommendation: Maintainers: install build tooling from a hash-locked requirements file, or use uv build with a lock, and delete the unused ci/deploy.sh. Consumers: verify the PyPI attestations, which currently pass.

### [LOW] Only the 2.x line is supported; 1.x gets no security fixes

R4 · Project stability · confidence high · checkpoint `stability`

The assessed version, 2.8.0, is on the supported line. Consumers still pinned to urllib3 1.x, for example through older transitive dependencies, get no security fixes.

Evidence: ✓ `src/SECURITY.md:23`

Recommendation: Make sure no dependency pins urllib3<2 anywhere in your dependency tree.

### [LOW] Scorecard Signed-Releases 2/10 and Branch-Protection 5/10, but PyPI artifacts carry valid attestations

R4 · Project stability · confidence high · checkpoint `stability`

Scorecard reports no signed GitHub release assets in the last 5 releases (2/10). Branch protection is not maximal on development and release branches (5/10). Pinned-Dependencies scores 8 because some dependencies are not pinned by hash. However, the PyPI wheel and sdist for 2.8.0 both verify with pypi-attestations, which covers provenance for what consumers actually install.

Evidence: ✓ `data/health.json`; ✓ `data/deep_raw/pypi-attestations-urllib3-2.8.0.out`

Recommendation: Install from PyPI and verify attestations. The GitHub signing gap is cosmetic for pip users.

### [LOW] Concentrated recent authorship (bus factor 2) in a mid-sized codebase

R4 · Project stability · confidence medium · checkpoint `stability`

Bus factor is 2 for both the 12-month and 24-month windows. One maintainer wrote about a third of commits over 24 months (54 of 165 in the last 12 months), and dependabot made 34 more. The codebase has about 24.6k lines of Python. This is mitigated by organization ownership, several long-standing co-maintainers with history in the project, 54 active authors, and 22/26 reviewed changesets. The xz-style precondition is not triggered: the top maintainer's activity has not declined and there are no fast-rising newcomers. 21 of 57 sampled open issues have had no reply for more than 30 days, and the median time to close an issue is 76 days. That is normal for a widely used library but shows limited triage capacity.

Evidence: ✓ `data/health.json`; ✓ `data/deep_scan.json`

Recommendation: Low concern. Re-check maintainer activity periodically.

### [LOW] Recently created accounts are contributing to security-relevant HTTP parsing and redirect code

R8 · Contributor & maintainer governance · confidence medium · checkpoint `contributors`

Account nishat-06 was 27 days old at its first commit here (2026-08-03). It has a small footprint (1 follower, no signing keys). Account spicysharkco was 76 days old at its first commit. Their merged changes touch security-relevant behaviour: redirect origin and Host handling, CR/LF/NUL sanitising of header values, and decompression and EOF handling. Some benign readings fit this: every commit was merged through a GitHub PR (committer GitHub, verified), and neither account has CODEOWNERS, tagging or publishing rights. health.json also shows no fast-rising newcomers (xz_precondition not triggered). Only nishat-06's #5101 (port 0 handling) is in the 2.8.0 target. The tag is dated 2026-09-15, and #5126, #5177 and the spicysharkco commits come after it. This is a hygiene and review-intensity note, not evidence of wrongdoing.

Evidence: ✓ `data/contributors.json:767`; ✓ `data/contributors.json:839`; ✓ `data/history.json:3966`; ✓ `data/history.json:3187`; ✓ `data/history.json:3096`; ✓ `data/history.json:3042`

Recommendation: Nothing is needed for 2.8.0 beyond normal review. Before you upgrade past 2.8.0, review the diffs of #5126, #5177, #5315 and #5316 yourself. Look for subtle weakening of redirect or header-injection checks. Also watch whether either account gains review or release rights.

### [LOW] Typosquats and an impersonation website trade on urllib3's name

R6 · Online reputation & reports · confidence medium · checkpoint `reputation`

Issue #5052 (May 2026) reports that urllib3.com is an unaffiliated site copying the project's branding. A maintainer confirmed it is not affiliated (Jul 2026); it currently links to the real GitHub downloads but could serve tampered files later. OSV lists malicious look-alike PyPI packages (e.g. urllib-slim, MAL-2026-1225), and an Island.io write-up describes a 2026 malware campaign that uses a urllib3 module path as a key-derivation string. All of these abuse the name; none involve the real package.

Evidence: ✓ <https://github.com/urllib3/urllib3/issues/5052>; ✓ <https://osv.dev/vulnerability/MAL-2026-1225>; ✓ <https://www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer>

Recommendation: Install only the exact PyPI name 'urllib3' from pypi.org or github.com/urllib3/urllib3, pin hashes in lockfiles, and ignore urllib3.com.

## Needs human review

Signals that would be blocking if confirmed. Each has innocent explanations too (re-tagging a botched release, build outputs, CI-generated files).

- `artifact_code_not_in_tree` urllib3 2.8.0: sdist: 1 code files not in the git tree; .pth files: []
- `artifact_code_not_in_tree` urllib3 2.8.0: wheel: 1 code files not in the git tree; .pth files: []

## Coverage and limitations

- repo-forensics: not_installed (mode `auto`).
- Unassessable (sbom, R7): The consumer SBOM (syft) catalogued 0 packages from the downloaded wheel, so Grype's 0 consumer matches do not independently confirm that urllib3 2.8.0 has no vulnerabilities. intel.json remains the source for urllib3's own advisories.
- Commit-forensics and contributor findings are leads for review, not proof. No reliable automated detector of malicious commits exists.
- Contributor signals describe account behaviour on public GitHub only; they are governance indicators, not accusations about people.
- No code from the project was executed. Behaviour that only appears at runtime can be missed.

## Sources

OSV.dev; GitHub Advisory Database (CC-BY-4.0); deps.dev (CC-BY-4.0); OpenSSF Scorecard; CISA KEV; FIRST EPSS; Software Heritage; npm, PyPI and crates.io registries; Hacker News (Algolia API); Stack Exchange (CC BY-SA); GitHub REST API. This product uses data from these services but is not endorsed by them.
