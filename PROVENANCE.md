# Provenance and clean-room note

repo-risk's native engine (everything under `scripts/` and `agents/`) was written
independently. It was **not** derived from the source code of any other scanner.

## What the authors looked at

- Public documentation and APIs: git documentation, GitHub REST API docs,
  OSV.dev, deps.dev, OpenSSF Scorecard (check definitions), Software Heritage,
  npm / PyPI / crates.io registry docs, FIRST EPSS, CISA KEV, SPDX license list.
- Public incident write-ups: xz-utils (CVE-2024-3094), event-stream, ua-parser-js,
  tj-actions/changed-files, Ultralytics, Nx "s1ngularity", Shai-Hulud, the
  chalk/debug and axios npm compromises, the March 2026 Trivy compromise.
- Our own prior-art research report (`../reports/Repo risk scanner prior art.md`).

## What the authors did not look at

- The source code of `alexgreensh/repo-forensics` (PolyForm Noncommercial 1.0.0).
  Only its public README (feature descriptions and CLI usage) was read, to write
  the optional adapter in `src/repo_risk/source/forensics/` (run as `scripts/forensics_adapter.py`). That adapter **invokes**
  a copy of repo-forensics that the user installed themselves; repo-risk does not
  bundle, copy or redistribute any of its code.
- The source of Trail of Bits' `supply-chain-risk-auditor` (CC-BY-SA-4.0). Its
  published output convention (clean / flagged / unassessable per criterion) is
  an idea, used here as a reporting convention.

## Licensing of optional tools

repo-risk calls these only if the user has installed them, and never installs them:

| Tool | License | Note |
|---|---|---|
| repo-forensics | PolyForm Noncommercial 1.0.0 | Commercial use needs a license from its author. |
| GuardDog | Apache-2.0 | |
| malcontent | Apache-2.0 | |
| OSV-Scanner | Apache-2.0 | Only `scan` is used, never `fix`. |
| Betterleaks / Gitleaks | MIT | |

Keep this file current: when a contributor adds a detection, record the public
source it came from in the commit message.

## Vendored schemas

Third-party JSON Schemas copied byte for byte into `vendor/schemas/`, used to validate tool output before the
checkpoint agents read it. Hashes in `vendor/schemas/manifest.json`; each directory keeps the project's license.

| Name | Version | License | Source |
|---|---|---|---|
| OSV schema | v1.9.3 | Apache-2.0 | https://github.com/ossf/osv-schema (`validation/schema.json`) |
| CycloneDX (with its SPDX, JSF and cryptography definitions) | 1.7.2 | Apache-2.0 | https://github.com/CycloneDX/specification (`schema/`) |
