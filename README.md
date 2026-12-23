# repo-risk

A Claude Code plugin that assesses an open-source GitHub project before you depend on it,
**without executing any of its code**. Run `/repo-risk <github-url>` and get a scored report
covering eight requirements. With Podman or Docker installed it runs in **deep mode**, which
resolves full dependency trees and runs 14 free scanners inside a locked-down container
sandbox (see [Deep mode](#deep-mode)).

| | Requirement | How it is checked |
|---|---|---|
| R1 | Supply chain | Dependency inventory (osv-scanner), deps.dev graph, non-registry sources, install-script deps (GuardDog in deep mode, Socket), typosquat review, CI publishing paths |
| R2 | Fraudulent / malicious commits | Commit triage + diff review, signing regressions, orphan / rewritten tags (Software Heritage), force pushes, registry publisher changes, provenance loss, published artifact vs git tree |
| R3 | Malware / spyware | Semantic review of build/install scripts, artifacts, regex leads, hidden Unicode, agent-instruction files; OSV `MAL-` and GitHub malware advisories; GuardDog (deep mode), optional malcontent, repo-forensics |
| R4 | Project stability | Activity, releases, bus factor, issue responsiveness, OpenSSF Scorecard, security policy, funding, end-of-life, "xz precondition" |
| R5 | License commercial-friendliness | Project license files + SPDX licenses of every dependency (deps.dev), classified; separate verdict, not legal advice |
| R6 | Online reputation | Hacker News, Stack Exchange, in-repo issue search, web search (incl. Reddit via search snippets) |
| R7 | Published security issues | OSV.dev, GitHub Advisory Database, repo security advisories, CISA KEV, EPSS |
| R8 | Contributor governance | Public GitHub account behaviour: age at first contribution, footprint, signing keys, publisher changes; project-relevant web search |

## How it works

```
/repo-risk owner/repo
  1 acquire.py     codeload tarball -> safe extraction (no symlinks/traversal/exec bits)
                   + bare, blobless git clone with hooks/LFS/submodules/credential helpers off
  2 collect.py     13 deterministic collectors (APIs + text parsing), each isolated
                   deep mode adds: resolve.py (dependency trees in the sandbox) and
                   deep_scan.py (containerised scanners)
     validate.py   checks every data file against schemas/ before agents read it (and their findings
                   before scoring)
  3 7 checkpoint subagents in parallel (9 in deep mode), read-only (Read/Grep/Glob; web
                   search only for reputation and contributors), strict JSON with file:line quotes
  4 score.py       re-verifies every citation, applies hard gates, scores per requirement
  5 rr-reducer     executive summary  ->  report.md + report.json in ./repo-risk-reports/
```

Design choices:

- **Nothing from the target runs.** No package manager, build, test, hook or script. Optional
  scanners are only used in static modes (`osv-scanner scan`, never `fix`, with repo-risk's own
  config so the project cannot hide packages).
- **Quarantined analysis.** The orchestrator (which has a shell) never reads repository
  content; the subagents that do have no shell and no write access. Prompt-injection attempts
  are reported as findings.
- **Deterministic scoring.** An LLM proposes; `score.py` disposes. Unverifiable citations lose
  confidence; hard gates need verified evidence. Missing data lowers confidence, never adds risk.
- **Lawful sources only.** No LinkedIn, no Reddit API, no scraping of security.snyk.io, no
  Google Custom Search (shutting down Jan 2027). Contributor checks assess account behaviour,
  not identity.

Hard gates (any one forces **High / Block**): known malware (OSV/GitHub), confirmed malicious
code, published artifact code absent from the git tag, an install script added in a patch
release, a rewritten release tag.

## Deep mode

`mode` is `auto` by default: deep when Podman or Docker is installed and running, lite
otherwise. Force it per run with `--mode deep|lite`, or in config.

**The sandbox.** Every container gets a read-only root filesystem, all Linux capabilities
dropped, `no-new-privileges`, an unprivileged user (65532), memory/CPU/process limits and a
size-capped `/tmp`. Only paths inside the run directory (or volumes repo-risk created) can be
mounted, the project always read-only, and never the engine socket, your home folder or
credentials. Network is **off**, except for steps that must fetch their own data; those sit
on an internal network with no route and no DNS whose only exit is a small allowlist proxy
([container/egress_proxy.py](container/egress_proxy.py)) that permits TLS to named hosts (the
package registry, the Grype DB, sigstore, github.com for the clone) and logs every attempt.
Blocked attempts during dependency resolution are reported as evidence.

GuardDog's maintainer-email-domain rules (is a maintainer's email domain unregistered, or
re-registered after the account was made?) speak WHOIS, not HTTPS, so for GuardDog's
`verify` step only, the proxy also opens a **WHOIS lane**: SOCKS5 on port 1080 that accepts
only port 43, only host *names* whose first label contains `whois` (resolved by the proxy, so the sandbox
still has no DNS), at most 512 bytes sent per connection (one domain name), 1 MiB received,
and 2,000 connections per run, all logged. (The name rule is a coarse filter; the caps and
port restriction are what contain the lane.) What leaves your machine there is the email
domains of the dependencies' maintainers, already public registry data. Turn it off with
`deep.guarddog_whois: false`. Check the sandbox on your machine:

```
uv run --locked --no-dev --no-build python -I scripts/sandbox.py doctor
```

**Resolving without executing.** Only manifest files are copied into the resolver (so a
project's `.npmrc`, `pip.conf`, `uv.toml`, `.cargo/config` or `rust-toolchain` cannot redirect
or run anything), and resolvers run with scripts and builds off: `npm install
--package-lock-only --ignore-scripts`, `uv pip compile --no-build` (refuses source-only
packages rather than building them), `go mod download` with `GOTOOLCHAIN=local` and
`GOPROXY` limited to proxy.golang.org, `cargo generate-lockfile`. Maven and Gradle are not
resolved in the sandbox because their resolution runs build logic. Instead, in both modes,
osv-scanner resolves `pom.xml` (and unpinned `requirements.txt`) through deps.dev, which runs
nothing. The generated lockfiles are inventoried by osv-scanner too. The project's own published package is
also installed the way an end user gets it (the **consumer tree**), scripts off. For PyPI
that means binary wheels only; an offline step unpacks just each wheel's `*.dist-info/`
metadata (never code) so Syft catalogs the tree like an installed `site-packages`.

**What deep mode adds** (all free, run locally):

| Tool | Adds |
|---|---|
| npm resolver / uv / go / cargo | Complete dependency trees, including manifests without lockfiles, and the consumer tree |
| `npm audit signatures`, pypi-attestations | Cryptographic verification of registry signatures and provenance |
| Syft + Grype | CycloneDX SBOMs and a second vulnerability matcher (dev vs runtime marked) |
| govulncheck | Go vulnerabilities that are actually reachable by call graph |
| malcontent | Capability **diff between the previous and current release**, and analysis of source and consumer tree |
| capa | Capabilities and ATT&CK techniques of bundled executables |
| GuardDog | Malware heuristics on source, published artifact and every consumer-tree dependency (npm and PyPI), including maintainer-email-domain checks over the WHOIS lane |
| Betterleaks | Secrets across the full git history (redacted) |
| sigverify (git + gpg/ssh) | Commit signatures verified locally against GitHub-published keys |
| zizmor, poutine | GitHub Actions supply-chain analysis |
| Opengrep + opengrep-rules | SAST |
| ScanCode Toolkit | File-level license and copyright detection (vendored copyleft, mismatched headers) |
| scc | Size and complexity, for bus-factor context |

Project-controlled suppressions are disabled (`.semgrepignore`, `nosemgrep`, `zizmor.yml`,
`gitleaks:allow`, `.poutine.yml`), because the project is what is under review.

**Images.** Pulled images are pinned by multi-arch digest
([container/images.json](container/images.json)); the scanner image is built locally from
[container/Containerfile.tools](container/Containerfile.tools), where every binary is
checked against a pinned SHA-256 and Python tools install from hash-locked requirements. The
first deep run pulls and builds about 3-4 GB (10-20 minutes); later runs reuse them. To
prepare ahead: `uv run --locked --no-dev --no-build python -I scripts/sandbox.py build`. Built images are tagged with a hash of
their Containerfile and locked inputs, so changing a pin always triggers a rebuild. The
scanner image is linux/amd64 today.

**Recommended on Windows and macOS:** give repo-risk its own Podman machine
(`podman machine init repo-risk` then `podman system connection default repo-risk`), so a
container escape would land in a throwaway VM rather than one you use for other work.

## Install

Requirements: Python 3.12+, [uv](https://docs.astral.sh/uv/), git, and (recommended) the `gh` CLI logged in for API rate limits.

repo-risk runs its scripts with `uv run --locked`, which builds its own environment in the plugin
folder from [uv.lock](uv.lock) on first use. Its runtime dependencies are
[zizmor](https://github.com/zizmorcore/zizmor) (MIT, GitHub Actions analysis) and
[jsonschema](https://github.com/python-jsonschema/jsonschema) (MIT, with `referencing`), which validates
repo-risk's own outputs against `schemas/`. Each is pinned to an exact version with every wheel
hash-checked; nothing is built from source (`no-build`).

```
/plugin marketplace add dknopp/repo-risk
/plugin install repo-risk@repo-risk
```

Then `/repo-risk https://github.com/owner/repo`.

### Pinned host tools

Binary tools that lite-mode checks run on your machine are pinned in
[config/host-tools.json](config/host-tools.json) (exact version, and a size and SHA-256 per OS
and CPU for Linux, Windows and macOS). On first use repo-risk downloads each one from its GitHub
release into `~/.repo-risk/tools/`, checks the hash before installing it, and re-checks it
before every run, so a modified binary is reinstalled and never run. To fetch them ahead of
time, or to see their state:

```
uv run --locked --no-dev --no-build python -I scripts/host_tools.py install
uv run --locked --no-dev --no-build python -I scripts/host_tools.py status
```

### Lite mode: optional host-installed scanners

Without a container engine, repo-risk can use these if you install them yourself, pinned to a
version you have verified (deep mode does not need them):

- malcontent (Apache-2.0): https://github.com/chainguard-dev/malcontent (Linux/macOS)
- Betterleaks or Gitleaks (MIT)

After the March 2026 Trivy compromise, install scanners from release assets you verify by
checksum, not from mutable tags.

GuardDog is not run on the host, even if installed. It downloads and unpacks every dependency,
and crafted archives have given it path-traversal-to-RCE and zip-bomb bugs (CVE-2026-22871,
CVE-2026-22870), so it runs only inside the deep-mode container. Lite mode therefore has no
per-dependency install-script check.

### Optional: repo-forensics

`forensics_engine` controls the optional [repo-forensics](https://github.com/alexgreensh/repo-forensics) adapter:

| Value | Behaviour |
|---|---|
| `auto` (default) | Run repo-forensics if it is installed; otherwise skip it. The native engine always runs. |
| `repo-forensics` | Require it; stop with a clear message if it is missing. |
| `native` | Never run it. |

Set it in `~/.repo-risk/config.json` (`{"forensics_engine": "native"}`) or per run with
`/repo-risk owner/repo --engine native`. repo-forensics is **PolyForm Noncommercial 1.0.0**:
commercial use requires a license from its author. Installing it as a Claude Code plugin also
adds its own global hooks and a scheduled threat-feed refresh; that is its behaviour, not
repo-risk's. repo-risk runs it with `--offline` and with API tokens removed from its environment.

## Configuration

Copy keys you want to change from `config/default-config.json` into `~/.repo-risk/config.json`.
Optional environment variables: `GITHUB_TOKEN` (else the `gh` token is used), `SOCKET_API_KEY`,
`BRAVE_API_KEY`, `NVD_API_KEY`.

## Limitations

- GitHub-hosted projects only. Registry forensics cover npm, PyPI and crates.io.
- Deep mode: Maven/Gradle trees are not resolved; Python projects with dynamic metadata or
  source-only dependencies cannot be resolved without building, so they are reported as
  unresolved; GuardDog's email-domain rules cannot check domains whose registry offers no
  port-43 WHOIS (e.g. Google's .dev/.app, RDAP only) or whose server name lacks "whois".
- Malicious-commit and contributor findings are leads for humans, not proof.
- Runtime-only behaviour can be missed because nothing is executed.
- Workflow analysis (zizmor) runs offline, so audits that need the GitHub API (impostor commits, known-vulnerable actions) are skipped.

## Development

```
uv run ruff check
uv run ruff format --check
uv run pylint src scripts container tests
uv run pytest -q -p no:cacheprovider
```

See [PROVENANCE.md](PROVENANCE.md) for the clean-room note.
