# Repo risk assessment: chalk/chalk

Scanned `v6.0.1` (latest release) at commit `47fc05abd461` on 2026-12-04. Run data: `<run-dir>/chalk`.

## Overall: **Moderate** (score 5.7/10, confidence High)

**License for commercial use: Commercial-friendly.** Project license `MIT` (permissive). This is not legal advice.

## Summary

chalk v6.0.1 is rated **Moderate risk (score 5.7) with High confidence**, mainly because of how releases are published. In September 2025 a phished maintainer npm account was used to publish a malicious 5.6.1. Releases are still pushed by hand from one npm account, with no provenance.

**Use it?** Adopt with conditions:
- Pin `chalk` to 6.0.1 (or another post-incident version) in a lockfile with integrity hashes. Make sure no lockfile or cache resolves 5.6.1.
- Use a minimum release-age (cooldown) policy or registry monitoring (for example Socket or OSV) before taking new versions.
- Install only the unscoped `chalk` from registry.npmjs.org, and block look-alike names.

The code itself is clean. The published 6.0.1 tarball matches the tagged source exactly, it has no runtime dependencies or install scripts, and its runtime code makes no network, eval or process calls.

**Top risks**
- **R1 Supply chain / R3 Malware:** A past npm account compromise led to the malicious chalk 5.6.1 (crypto-wallet hijacker). It was fixed within hours and does not affect 6.0.1.
- **R6 Reputation:** In 2026 the maintainer declined npm Staged Publishing and still relies on manual 2FA. That kind of 2FA was already bypassed by phishing in the 2025 attack.
- **R4 Stability:** Bus factor is 1. One maintainer makes 83% of commits and is the only npm publisher.
- **R2 Malicious commits:** 5.6.1 is missing from the registry, and releases are still published by hand without provenance.
- **R8 Governance:** One person controls both publishing and merging, with no branch protection and little code review.

No hard gates and no "needs human review" candidates were raised.

**License:** chalk is MIT and has no runtime dependencies, so it is fine for commercial use (distribution, SaaS and internal use) as long as the copyright notice is kept. This is not legal advice.

**What we could not check:** Every requirement was assessed and no data collectors failed. However, the osv-scanner, guarddog, malcontent and secrets scanners and the repo-forensics tool were not installed, so their automated checks did not run. Some reputation findings rest on search-result snippets and were only checked for URL format.

## Scorecard

| | Requirement | Rating | Score | Flagged | Top finding |
|---|---|---|---|---|---|
| R1 | Supply chain | Moderate | 5.7 | 4 | Past npm publishing-account compromise led to a malicious chalk release (5.6.1, Sept 2025) |
| R2 | Fraudulent / malicious commits | Moderate | 4.2 | 2 | Version 5.6.1 is missing from the registry, and releases are still published by hand without provenance |
| R3 | Malware / spyware | Moderate | 5.0 | 1 | An earlier release of this project was published with malware |
| R4 | Project stability | Moderate | 5.8 | 3 | Bus factor 1: a single maintainer dominates commits and holds sole npm publish rights |
| R5 | License commercial-friendliness | Low | 0.0 | 0 | – |
| R6 | Online reputation & reports | Moderate | 4.5 | 3 | Maintainer declined Staged Publishing in 2026; releases rely on one npm publisher with manual 2FA and no provenance |
| R7 | Published security issues | Low | 0.0 | 0 | – |
| R8 | Contributor & maintainer governance | Moderate | 5.2 | 2 | Prior maintainer account takeover: co-maintainer npm account (qix) phished in Sept 2025, malicious chalk 5.6.1 published; since remediated |

R5 is shown for completeness; it feeds the license verdict, not the security rating. R6 and R8 are capped below High.

## Findings (15)

### [MEDIUM] Past npm publishing-account compromise led to a malicious chalk release (5.6.1, Sept 2025)

R1 · Supply chain · confidence high · checkpoint `advisories`

The malware advisory, and the references it lists, record that chalk 5.6.1 was published with malicious code during the September 2025 npm supply-chain attack. The publishing path (maintainer npm credentials) was compromised once. The response was quick: 5.6.2 was published 2025-09-08T14:47:54Z, before the OSV entry itself (2025-09-08T17:11:19Z), and 5.6.1 is gone from the version list. Still, the registry data shows the latest release (6.0.1) has no SLSA provenance and no attestations, and Scorecard detects no packaging workflow. Releases are therefore still published by hand from a maintainer account and cannot be checked against the source. A compromise of that account could happen again. This is a weakness in how releases are published, not a vulnerability in the current code.

Evidence: ✓ `data/intel.json`; ✓ `data/packages.json`; ✓ <https://www.aikido.dev/blog/npm-debug-and-chalk-packages-compromised>

Recommendation: Pin chalk to an exact, reviewed version with lockfile integrity hashes, and turn on install-time malware screening (for example npm audit signatures or a registry firewall) for new versions. Encourage upstream to publish with npm provenance or trusted publishing.

### [MEDIUM] Bus factor 1: a single maintainer dominates commits and holds sole npm publish rights

R4 · Project stability · confidence high · checkpoint `stability`

Bus factor is 1 over both 12 and 24 months. The top maintainer has 83% of commits over 24 months, and only 2 authors were active in the last 12 months. The npm package lists a single maintainer (sindresorhus). Mitigating factors: the repo belongs to an Organization (chalk), a second long-standing contributor (Qix-) has historically published releases, and activity is not declining. The xz precondition is NOT triggered: the top maintainer's activity has not declined and there are no fast-rising newcomers. The concentration still matters because one npm account controls publishing for a very widely used package, and that account kind was compromised in Sep 2025 (see E-3).

Evidence: ✓ `data/health.json`; ✓ `data/releases.json`

Recommendation: Accept for a mature library, but pin exact versions and review lockfile updates to chalk. Watch whether co-maintainers get npm publish rights.

### [MEDIUM] Release integrity: no npm provenance on any version, even after the Sep 2025 malicious 5.6.1 publish

R4 · Project stability · confidence high · checkpoint `stability`

releases.json shows provenance=false for every sampled version and had_provenance_before_latest=false. The CI workflow only tests; there is no publishing workflow (Scorecard Packaging=-1, Signed-Releases=-1). Releases are therefore published manually from a maintainer's machine or account. intel.json records the malware advisory MAL-2025-46969 / GHSA-2v46-p5h4-248w for chalk = 5.6.1 (published 2025-09-08), which was the widely reported npm account hijack. It was handled: 5.6.2 followed and the latest version 6.0.1 is not affected. However, the publishing process still has no provenance or trusted-publishing signal, so consumers cannot verify that a tarball came from the tagged source. The compromise itself is covered by other checkpoints (R1/R7); here it is relevant as security-process history.

Evidence: ✓ `data/releases.json`; ✓ `data/intel.json`; ✓ <https://github.com/advisories/GHSA-2v46-p5h4-248w>

Recommendation: Consume 6.0.1 or later; make sure no lockfile resolves 5.6.1. Verify tarball contents against the tag for new releases (the code checkpoint does this). Encourage upstream to adopt npm trusted publishing with provenance.

### [MEDIUM] Prior maintainer account takeover: co-maintainer npm account (qix) phished in Sept 2025, malicious chalk 5.6.1 published; since remediated

R8 · Contributor & maintainer governance · confidence high · checkpoint `contributors`

releases.json shows historical versions published by the 'qix' npm account (e.g. 2.1.0, 2.2.2) and flags 5.6.1 as present in history but unpublished. Public reporting from multiple security vendors says the qix npm account (GitHub Qix-, the #2 all-time contributor) was taken over through an npm-support phishing email with adversary-in-the-middle 2FA capture on 2025-09-08, and malicious chalk 5.6.1 (crypto-wallet hijacker) was published. The reports say the GitHub repository was not affected. The chalk org owner then republished clean versions and removed the compromised account's access. Current state matches that account: npm maintainers list only 'sindresorhus', and every release from 5.6.2 through the target 6.0.1 was published by 'sindresorhus'. The 6.0.1 artifact is identical to the gitHead commit. So the incident is historical and remediated, and it does not affect the target version. It still shows that this package's publish path has already been abused through maintainer credential theft, and publishing still relies on a personal npm token with no provenance (had_provenance_before_latest=false).

Evidence: ✓ `data/releases.json`; ✓ `data/contributors.json`; ✓ <https://www.theregister.com/2025/09/08/dev_falls_for_phishing_email>; ✓ <https://www.stepsecurity.io/blog/20-popular-npm-packages-compromised-chalk-debug-strip-ansi-color-convert-wrap-ansi>; ✓ <https://www.sonatype.com/blog/npm-chalk-and-debug-packages-hit-in-software-supply-chain-attack>; ✓ <https://snyk.io/blog/npm-supply-chain-attack-via-open-source-maintainer-compromise>

Recommendation: Pin chalk to 6.0.1 (or another post-incident version) by lockfile integrity hash, and make sure 5.6.1 is absent from every lockfile and cache. Ask upstream to adopt npm trusted publishing/provenance so a stolen account token alone cannot ship a release.

### [MEDIUM] An earlier release of this project was published with malware

R3 · Malware / spyware · confidence high · checkpoint `system`

MAL-2025-46969 (2025-09-08): Malicious code in chalk (npm). The version you would install today is not affected, but a past compromise shows the publishing path was breakable; check what changed since (2FA, trusted publishing, provenance).

Evidence: ✓ `data/intel.json`; ✓ <https://osv.dev/vulnerability/MAL-2025-46969>

Recommendation: Pin versions with integrity hashes and avoid the affected versions; prefer releases with provenance.

### [MEDIUM] Version 5.6.1 is missing from the registry, and releases are still published by hand without provenance

R2 · Fraudulent / malicious commits · confidence medium · checkpoint `commit_forensics`

releases.json shows 5.6.1 was published to npm and later removed. 5.6.2 followed on 2025-09-08 with only a version bump (commit 51557784), which fits a release made to replace a bad one. The timing matches the September 2025 phishing of an npm maintainer account, when malicious chalk 5.6.1 was pushed to the registry. That link comes from public reporting, not from this run's data, which is why confidence is medium. The current target, 6.0.1, is not affected. Its gitHead 47fc05ab is on main and tagged v6.0.1, and all 12 files in the artifact are identical to the tagged tree. The weakness that remains is how releases are published. No version has npm provenance, including 6.0.0 and 6.0.1. The only workflow (.github/workflows/main.yml) runs tests and has no publish step. So publishing still depends on one maintainer's npm credentials and a manual publish, which is the path abused in 2025. A benign reading of the missing version, such as a routine yank, is possible. It does not change the publishing-path point.

Evidence: ✓ `data/releases.json:536`; ✓ `data/releases.json:11`; ✓ `data/workflows.json`

Recommendation: Pin chalk to 6.0.1 or 5.6.2 or later with a lockfile and integrity hashes, and never resolve 5.6.1. Watch for future releases with no matching tag or gitHead. Ask upstream to adopt npm trusted publishing with provenance.

### [MEDIUM] Maintainer declined Staged Publishing in 2026; releases rely on one npm publisher with manual 2FA and no provenance

R6 · Online reputation & reports · confidence medium · checkpoint `reputation`

Issue #685 (opened 2026-06-20) notes that chalk has about 445M weekly downloads, a single npm publisher and no OIDC provenance. It cites the 2026 axios, TanStack and @redhat-cloud-services compromises and proposes npm Staged Publishing. On 2026-07-25 the maintainer replied that it is 'not much of an improvement over using manual 2FA code input like I do now' and closed the issue. packages.json agrees: the 6.0.1 release lists no SLSA provenance or attestations, and Scorecard detects no publishing workflow. The Sept 2025 incident succeeded by phishing an npm account that had 2FA, so manual TOTP 2FA has already been bypassed in this package family. This is a reasoned maintainer decision, not misconduct. Still, a phishing-based takeover of a single high-value publisher remains a credible threat, so I flagged it as medium.

Evidence: ✓ <https://github.com/chalk/chalk/issues/685>; ✓ `data/reputation.json`; ✓ `data/packages.json`

Recommendation: Consume chalk through a lockfile with integrity hashes and a minimum release-age (cooldown) policy. Monitor new chalk versions with a registry-monitoring tool such as Socket or OSV before upgrading.

### [LOW] No lockfile and floating caret ranges for dev/CI dependencies; CI runs unpinned npm install

R1 · Supply chain · confidence high · checkpoint `dependencies`

Lockfiles are deliberately turned off. Every CI run and every contributor setup resolves the latest matching versions of 11 dev dependencies (xo, ava, c8, typescript, execa and others) and their trees, so a compromised dev dependency would be pulled into CI right away. Actions are pinned by tag, not SHA (Scorecard Pinned-Dependencies 0). The workflow has no publish step and its token has no write permissions, so the reach is limited to the maintainer's and contributors' machines and CI, not consumers. This is a common, deliberate choice for small libraries, hence low severity.

Evidence: ✓ `src/.npmrc:1`; ✓ `src/.github/workflows/main.yml:20`; ✓ `src/.github/workflows/main.yml:16-17`; ✓ `data/packages.json`

Recommendation: Consumers: no action. Maintainers: consider committing a lockfile, or using npm ci with one in CI, and pinning actions by commit SHA.

### [LOW] CI workflow has no permissions block and uses tag-pinned first-party actions

R1 · Supply chain · confidence high · checkpoint `code_malware`

The only workflow runs npm install and npm test on push and pull_request. It has no privileged triggers (no pull_request_target or workflow_run), uses no secrets and has no publish step, so it is not a meaningful route to compromising the release. It has no explicit permissions block, and actions/checkout and actions/setup-node are pinned by tag, not by SHA. Both are hygiene issues.

Evidence: ✓ `src/.github/workflows/main.yml:16`; ✓ `data/workflows.json`

Recommendation: Optional hardening: add 'permissions: contents: read' and pin the actions to commit SHAs.

### [LOW] Weak repository governance controls per OpenSSF Scorecard (4.1/10)

R4 · Project stability · confidence high · checkpoint `stability`

Branch-Protection=0, Code-Review=3 (9/30 changesets approved), Token-Permissions=0 (the workflow has no permissions block), Pinned-Dependencies=0 (only first-party actions, pinned by tag rather than SHA), SAST=0, Fuzzing=0, CII-Best-Practices=0. Dangerous-Workflow=10 and Binary-Artifacts=10. The only workflow runs on push/pull_request (no privileged triggers) and only runs npm install/test, so the practical CI risk is small. Lack of branch protection and review means the main maintainer can push unreviewed code directly, which is typical of single-maintainer projects.

Evidence: ✓ `data/health.json`; ✓ `src/.github/workflows/main.yml:16`; ✓ `data/workflows.json`

Recommendation: Low priority. If chalk is critical to you, pin versions and diff releases. Upstream could add a 'permissions: contents: read' block and branch protection.

### [LOW] Single person holds publish and merge control (bus factor 1, sole npm maintainer, no branch protection)

R8 · Contributor & maintainer governance · confidence high · checkpoint `contributors`

health.json reports bus_factor_12m=1 and bus_factor_24m=1, top maintainer share 0.83 over 24 months, and only 2 active authors in 12 months. The Scorecard checks report Branch-Protection 0 and Code-Review 3 (9/30 approved changesets). releases.json lists a single npm maintainer. The concentration is in a long-established account, and xz_precondition is not triggered (activity has not declined, and there are no fast-rising newcomers). It is still a governance single point of failure: one compromised credential or one departure affects the whole release path.

Evidence: ✓ `data/health.json`; ✓ `data/releases.json`

Recommendation: Watch for new npm maintainers or publishers on future releases and review each upgrade's diff. Consider an internal mirror with a delay before new versions are accepted.

### [LOW] Historical account takeover: chalk@5.6.1 was published with crypto-stealing malware (Sept 2025). The incident is resolved and does not affect v6.0.1

R6 · Online reputation & reports · confidence high · checkpoint `reputation`

This is a credible, widely corroborated incident. On 2025-09-08 a co-maintainer's npm account was phished. The attacker published chalk@5.6.1 and several sibling packages (ansi-styles, supports-color, strip-ansi and others) containing browser-side code that hijacked crypto wallet transactions. Sources include the in-repo issue #656 (44 comments, retitled RESOLVED), GHSA-2v46-p5h4-248w (OSV MAL entry), Aikido, Sonatype, Semgrep, Checkmarx and The Register, plus a 1372-point HN thread in which the compromised maintainer acknowledged the takeover. According to the lead maintainer, the malicious versions were live for about 2 hours. npm removed them, clean 5.6.2 was published, and the compromised account was removed. No formal postmortem was published; third-party write-ups fill that gap. The target v6.0.1 (published 2026-09-27) is not affected, and no advisory was found for any version other than 5.6.1. The incident was resolved quickly and is over a year old, so on its own it is low residual risk. Its relevance today is the publishing model it exposed (see F-2).

Evidence: ✓ <https://github.com/chalk/chalk/issues/656>; ✓ <https://advisories.gitlab.com/npm/chalk/GHSA-2v46-p5h4-248w/>; ✓ <https://www.aikido.dev/blog/npm-debug-and-chalk-packages-compromised>; ✓ <https://news.ycombinator.com/item?id=45169657>; ✓ <https://www.theregister.com/2025/09/08/dev_falls_for_phishing_email>; ✓ <https://www.sonatype.com/blog/npm-chalk-and-debug-packages-hit-in-software-supply-chain-attack>; ✓ `data/reputation.json`

Recommendation: Make sure no lockfile resolves chalk to 5.6.1 or to the other packages compromised on 2025-09-08. Pin exact versions with integrity hashes.

### [LOW] Abandoned dev dependency matcha ^0.7.0 used for benchmarks

R1 · Supply chain · confidence medium · checkpoint `dependencies`

matcha is an old benchmarking tool that has not been updated in many years, and it brings an old transitive tree into developer installs. It is used only by the 'bench' script, is dev-only, and does not ship to consumers. Its staleness comes from general knowledge, not from the data in this run, hence medium confidence.

Evidence: ✓ `src/package.json:61`

Recommendation: Maintainers could replace it with a maintained benchmark tool such as tinybench. Consumers are not affected.

### [LOW] Three older published versions have gitHeads that are on no branch

R2 · Fraudulent / malicious commits · confidence medium · checkpoint `commit_forensics`

The gitHeads of 2.4.2 (9776a2ae), 4.1.1 (89e9e3a5) and 4.1.2 (95d74cbe) exist in the clone but are on no branch, and their tags are orphaned. Tags v1.1.2 and v1.1.3 are also orphaned. This is the shape of an imposter commit. The benign reading is more likely here: these are maintenance releases for older major lines, cut from branches that were later deleted. The tags are from the maintainers of that period, and Software Heritage reports no rewritten tags. None of these versions is the target.

Evidence: ✓ `data/releases.json`; ✓ `data/history.json`

Recommendation: Informational for 6.x users. If you depend on 2.x or 4.x, compare the published tarball with the tagged commit before trusting it.

### [LOW] Ongoing typosquatting of the chalk name (chalk-tempalte, chalk-node, chalk-utils, chalk-ultra, chlklib)

R6 · Online reputation & reports · confidence medium · checkpoint `reputation`

Security vendors (Socket, OSV MAL entries, The Register) report several malicious look-alike packages in 2024-2026 that target chalk users through name confusion: chalk-node impersonated the maintainer, chalk-tempalte carried a Shai-Hulud copycat, and chlklib, chalk-utils and chalk-ultra used install-time payloads. packages.json also lists 7 other packages that claim this repo (e.g. @srdstore/chalk, @kenzdev/chalk). These do not implicate the genuine chalk package; the risk is that a dependency typo pulls in a look-alike. These details come from search snippets; I did not open each advisory.

Evidence: ✓ <https://socket.dev/blog/author-typosquatting-on-npm>; ✓ <https://socket.dev/blog/kill-switch-hidden-in-npm-packages-typo-squatting-chalk-and-chokidar>; ✓ <https://osv.dev/vulnerability/MAL-2026-6470>; ✓ <https://www.theregister.com/cyber-crime/2026/05/18/shai-hulud-copycat-hits-another-npm-package/5242180>; ✓ `data/packages.json`

Recommendation: Check that the dependency name is exactly 'chalk' from registry.npmjs.org, and block unscoped look-alikes in the package policy.

## Coverage and limitations

- Optional scanners not installed: osv-scanner, guarddog, malcontent, secrets. Install them for more malware coverage (see README).
- repo-forensics: not_installed (mode `auto`).
- Commit-forensics and contributor findings are leads for review, not proof. No reliable automated detector of malicious commits exists.
- Contributor signals describe account behaviour on public GitHub only; they are governance indicators, not accusations about people.
- No code from the project was executed. Behaviour that only appears at runtime can be missed.

## Sources

OSV.dev; GitHub Advisory Database (CC-BY-4.0); deps.dev (CC-BY-4.0); OpenSSF Scorecard; CISA KEV; FIRST EPSS; Software Heritage; npm, PyPI and crates.io registries; Hacker News (Algolia API); Stack Exchange (CC BY-SA); GitHub REST API. This product uses data from these services but is not endorsed by them.
