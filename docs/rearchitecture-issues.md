# Rearchitecture: draft relay issues

Drafted 2026-12-22 for `/relay:issues`. Each section is one issue body. Relay agents can't see the
chat that produced this, so every issue repeats the context it needs.

## Shared context (include in every issue)

- repo-risk is a Claude Code plugin that rates an open-source project's risk without ever executing its
  code. The skill (`skills/repo-risk/SKILL.md`) runs every script as
  `uv run --locked --no-dev --no-build --project "${CLAUDE_PLUGIN_ROOT}" python -I scripts/<name>.py`.
  `collect.py` starts each collector as `scripts/<name>.py`. Those paths must keep working, so
  each `scripts/<name>.py` that stays an entry point becomes a thin wrapper around package code.
- Runtime Python dependencies are allowed when they are pinned exactly and hash-locked in `uv.lock`
  (wheels only, `no-build = true`). Binary tools are pinned in `config/host-tools.json` and installed by
  `scripts/host_tools.py` with SHA-256 checks.
- **Registered decisions** (Basic Memory, project `main`, folder `decisions/`, and `docs/checks-review.md`):
  1. No hand-written code that duplicates an open-source tool, unless a specific decision note
     registers the exception. Otherwise call the tool. A missing or failing tool makes the check
     *unassessable*, never clean. No regex or parser fallbacks.
  2. Lite vs deep: lite = quick, and runs nothing from the target, on the host. Deep = long-running,
     or needs the container sandbox.
  3. Must run on Windows, Linux and macOS (amd64 and arm64). A tool with no build for one platform
     runs in the deep-mode container.
  4. Never execute the scanned project's code.
- Standards: ruff and pylint configs in `pyproject.toml` (line length 120, 600-line module cap), full
  type hints, pathlib, logging (print only in CLI modules). Checks: `uv run ruff check`,
  `uv run ruff format --check`, `uv run pylint src scripts container tests`,
  `uv run pytest -q -p no:cacheprovider`.
- Behaviour must not change unless the issue says so: CLI arguments, `--help` text, log messages and the
  JSON keys agents and `score.py` read stay the same. Compare each wrapper's `--help` and an offline
  collector run (`inventory`, `dependencies`, `workflows`, `scanners` on a local run dir) before and after.
- Package layout: code moves to `src/repo_risk/` (pytest already has `pythonpath = [".", "src"]`). Wrappers
  in `scripts/` add `src` to `sys.path` and call the package's `main()`. `PLUGIN_ROOT` must still resolve to
  the repository root. `container/` stays where it is (the image hash covers it).

---

## 1. Split `common.py` into `repo_risk.core`

Route: plan · Model: sonnet · Depends on: none

**Problem.** `scripts/common.py` (593 lines, at the module cap) mixes paths, config, the `Run` directory,
HTTP and GitHub calls, file walking, hardened git, logging and CLI helpers.

**Desired outcome.** `src/repo_risk/core/`, split by job: `paths.py` (`PLUGIN_ROOT`, config paths),
`constants.py`, `config.py`, `run.py` (`Run`, `Run.create`, `write_json`, `Status`), `logs.py`, `targets.py`,
`http.py`, `files.py`, `git.py`, `deps.py`, `cli.py` (`run_from_argv`, `main_guard`), `extract.py`
(from `scripts/extract.py`). `repo_risk/core/__init__.py` re-exports the former `common` API.
`scripts/common.py` and `scripts/extract.py` become shims re-exporting it (including the private names
tests use), so no other script changes yet.

**Acceptance criteria**
- [ ] Every script still imports and runs; all checks pass; `--help` output unchanged.
- [ ] A test asserts `PLUGIN_ROOT / ".claude-plugin"` exists.
- [ ] No module over 600 lines; `core` imports nothing else from the project.

---

## 2. Tool interface, Results model and the check registry

Route: full · Model: opus · needs-plan-review · Depends on #1

**Problem.** Every check is a separate script with its own way of running tools and writing JSON.
Lite/deep placement lives in hard-coded lists in `collect.py`. Nothing records which checks are
hand-written or why.

**Desired outcome.** `src/repo_risk/tools/`:
- `base.py`: an abstract `Tool` with typed metadata: `name`, `description`, `long_running`,
  `requires_sandbox`, `license` (an SPDX id from a `License` StrEnum, replacing the free-text
  `OSS_LICENSES` dict in the user's sketch). `mode` is derived: lite only when neither `long_running`
  nor `requires_sandbox`. Abstract `run(context: RunContext) -> Results`.
  - `ExternalTool(Tool)`: wraps an OSS program: pinned version, where it comes from (`uv.lock` package or
    `config/host-tools.json` entry), how it's invoked, and output parsing. A missing tool returns an
    unassessable `Results`.
  - `SelfDefinedTool(Tool)`: repo-risk's own logic. It must name the registered decision that allows it
    (`decision: str | None`). `None` means "pending review" and is listed by a test, so the user's
    later check review can work through them.
- `results.py`: `Results` dataclass: `check`, `status` (`core.Status`), `tool`, `tool_version`,
  `started`/`finished`, `findings` (list of `Finding`: id, severity enum, title, location, evidence,
  source tool), `artifacts` (paths of raw outputs), `errors`, `data` (check-specific payload, kept
  backward-compatible with today's JSON). `to_json()` produces the file the agents read.
- `src/repo_risk/checks.py`: `class Check(StrEnum)` listing every check by name, and
  `REGISTRY: dict[Check, Tool]` filled in one place. That is the single list of all checks.
- Migrate **one** check end to end as the reference: `workflows` (zizmor, `ExternalTool`).

**Acceptance criteria**
- [ ] The interface follows the user's sketch (`Tool`, `SelfDefinedTool`, `Results`) with the above
      additions; the plan explains any departure.
- [ ] `workflows` runs through the registry; its JSON output is unchanged apart from added envelope fields.
- [ ] A test asserts every `Check` has a registry entry and every `SelfDefinedTool` names a decision or is
      listed as pending review.
- [ ] Works on Windows, Linux and macOS (no POSIX-only code).

---

## 3. JSON Schemas for every analysed output, validated on write and before hand-off

Route: full · Model: sonnet · Depends on #2

**Problem.** Agents and `score.py` read JSON files from `data/` whose shape nothing checks. A collector
bug can hand an agent a malformed or empty file that it reads as "clean".

**Desired outcome.**
- `schemas/` with JSON Schema (draft 2020-12) files: the `Results` envelope, `Finding`, each check's
  `data` payload as checks migrate (start with `workflows`, `collect_status`, `scored.json`, and the agent
  findings files `score.py` loads), the config files.
- Validation with `jsonschema` (MIT; pinned and hash-locked in `uv.lock`), not a hand-written validator.
- `Run.write` validates before writing. An invalid result is written as an unassessable record with the
  validation errors, never silently.
- `scripts/validate.py <run_dir> [--stage lite|deep|score]`: validates everything an agent will read. The
  skill runs it before dispatching checkpoint agents and stops (or marks checks unassessable) on failure.
  Update `skills/repo-risk/SKILL.md` for this step.
- Tests: each schema is itself valid; sample outputs from fixtures validate; a broken sample fails.

**Acceptance criteria**
- [ ] Every JSON file an agent or the scorer reads has a schema, and a test enforces it for registered checks.
- [ ] Validation runs on write and in the pre-hand-off step; failures are visible in the run's status.

---

## 4. Validate third-party resources before agents read them

Route: plan · Model: sonnet · Depends on #3

**Problem.** Agents also read raw tool outputs and generated files: SARIF, SBOMs, osv-scanner and
Scorecard JSON, zizmor output, diffs and text excerpts.

**Desired outcome.** Each resource type an agent reads has a validator that uses the format's official
schema or library (SARIF 2.1.0 schema, CycloneDX/SPDX schemas or `cyclonedx-python-lib`, the OSV schema)
vendored at a pinned version with a recorded SHA-256. Text resources (diffs, excerpts) get checks for size
limits, UTF-8 decoding, and hidden/bidi control characters flagged rather than passed through. The
`validate.py` step from #3 runs these too. List every resource the agents read (`agents/*.md` say which
files each reads) and cover all of them.

**Acceptance criteria**
- [ ] Table in the PR: resource → validator → source of schema.
- [ ] A test feeds one valid and one invalid sample per resource type.

---

## 5–9. Move each check group into a package as `Tool` implementations

Five issues, one per group. Each: Route: plan · Model: sonnet · Depends on #2, #3. They touch separate
files and can run in parallel. Each issue:
- moves its modules into `src/repo_risk/<group>/`, splitting large modules by job, with tables, regexes
  and weights in a `constants.py` (example: `history/constants.py` holds `SENSITIVE`, `WEIGHT`,
  `NEW_BINARY`, `LOG_FIELDS`, the thresholds);
- turns each check into an `ExternalTool` or `SelfDefinedTool` registered in `checks.py`;
- adds each check's payload schema;
- keeps `scripts/<name>.py` as a thin wrapper and test imports working (re-export from the wrapper until #10);
- for each `SelfDefinedTool`, links the decision note that allows it, or marks it pending review.
  It does not invent decisions.

| # | Group | Modules |
|---|---|---|
| 5 | `history` | `history.py`, `history_tags.py` |
| 6 | `supply_chain` | `dependencies/`, `packages.py`, `intel.py`, `releases.py`, `release_artifacts.py`, `host_tools.py` |
| 7 | `source` | `inventory.py`, `workflows.py` (after #2), `scanners.py`, `forensics_adapter.py` |
| 8 | `project` and `licenses` | `health.py`, `reputation.py`, `contributors.py`, `licenses.py` |
| 9 | `deep` (Route: full) | `sandbox.py`, `deep_scan.py`, `deep_code.py`, `deep_summaries.py`, `resolve.py`, `resolve_consumers.py`. Each deep step is a `Tool` with `requires_sandbox`/`long_running`; `deep_scan` runs them from the registry. `test_deep.py` patches `sandbox.CONTAINER_DIR`: keep it in the same module as `build_inputs_digest` and update the test. |

**Acceptance criteria (each)**
- [ ] All checks pass; `--help` and offline collector JSON unchanged apart from envelope fields.
- [ ] Every check in the group is in the registry with a schema.

---

## 10. Registry-driven pipeline; remove shims

Route: full · Model: sonnet · Depends on #5, #6, #7, #8, #9

**Desired outcome.** `src/repo_risk/pipeline/` holds `acquire`, `collect`, `report` and `score/` (split
into `constants`, `evidence`, `findings`, `gates`, `scoring`). `collect` picks lite/deep checks from the
registry's derived mode instead of `LITE_STAGES`/`DEEP_STAGES`/`TIMEOUTS`. Delete the `common`/`extract`
shims and the wrapper re-exports. Tests import from `repo_risk`. Remove the `scripts/*.py` T20 ignores.

**Acceptance criteria**
- [ ] No hard-coded collector list remains; stage order unchanged.
- [ ] A test checks every registered check has a `scripts/<name>.py` wrapper where `collect` needs one.

---

## 11. "Adding a check" docs for humans and agents

Route: plan · Model: sonnet · Depends on #10

**Desired outcome.** A README section, linked from `CLAUDE.md`/`AGENTS.md`. It covers: the decision rules
(call OSS first; a self-written check needs a registered decision; lite vs deep), and a step list: add the
`Check` member, implement `ExternalTool`/`SelfDefinedTool`, pin the tool (uv or `host-tools.json` on all
platforms), add the schema, register it, add tests, and say which agent reads it. Include a copyable
template module (`src/repo_risk/tools/template.py` or in the docs). A completeness test fails when any step
is missing for a registered check.

**Acceptance criteria**
- [ ] Following the docs, a new trivial check can be added by touching only the documented files
      (demonstrate in the PR, then remove it).

---

## 12. CI on Windows, Linux and macOS

Route: plan · Model: sonnet · priority:low · Depends on #10

GitHub Actions matrix (windows-latest, ubuntu-latest, macos-latest) running ruff, pylint and pytest via
`uv`, actions pinned by SHA. The workflow must pass zizmor (`--offline`).

---

## After the issues: the user's check review

Not an issue. When #12 is done, the user reviews every check again. The "pending review" list from the
registry test, plus `docs/checks-review.md`, is the starting point.
