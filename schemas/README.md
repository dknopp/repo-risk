# Schemas

JSON Schemas (draft 2020-12) for the JSON repo-risk reads and writes.

- `common/`: the `Results` envelope, `Finding`, `Status`, the `invalid` record and the generic data-file schema.
- `data/<name>.schema.json`: the schema of the run's `data/<name>.json`.
- `deep/<step>.schema.json`: one payload schema per deep_scan step (`repo_risk.checks.DeepStep`): the keys that step
  writes under `deep_scan.json` `tools`. `data/deep_scan.schema.json` composes them all; `deep/common.schema.json`
  holds the shared sandbox-run, brief and egress shapes.
- `findings/checkpoint.schema.json`: what each checkpoint subagent returns
  (see `skills/repo-risk/references/finding-schema.md`).
- `config/`: `default-config.json` (and the user's override) and `host-tools.json`.

Every file has `$id` `https://schemas.repo-risk.invalid/<path under schemas/>` and uses relative `$ref`s. The files
are loaded once into a registry; nothing is ever fetched over the network.

**Adding a check:** when a check migrates, add `schemas/data/<check>.schema.json` composing
`../common/results.schema.json` through `allOf` (a test enforces it).

**When validation fails:** the file is replaced by an `invalid` record (`status: "invalid"`, with the errors) and the
original is kept in `data/invalid/`. A data file with no schema of its own yet must be a non-empty JSON object
(`common/data-file.schema.json`), checked by `scripts/validate.py` only.
