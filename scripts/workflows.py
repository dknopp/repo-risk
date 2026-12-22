"""Checkpoint D/C data: GitHub Actions workflow risk, from zizmor.

zizmor (MIT) is a locked dependency of repo-risk (pyproject.toml, uv.lock, hash-verified), installed
next to the Python interpreter that runs this script. It reads the workflow, action and Dependabot
files as data and never runs them. It always runs with --offline and with no token in its
environment. The project's own zizmor config and inline ignores are disabled, because the project
is the thing under review.

If zizmor cannot be found, the check is recorded as "not installed", which makes CI coverage
unassessable rather than clean.

Usage: python -I workflows.py <run_dir>
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import Run, Status, load_config, log, main_guard, run_from_argv, walk_files  # noqa: E402
from deep_summaries import ZIZMOR_SEVERITY_ORDER, summarise_zizmor  # noqa: E402

WORKFLOW_FILE = re.compile(
    r"^(\.github/(workflows/[^/]+\.ya?ml|actions/.+/action\.ya?ml|dependabot\.ya?ml)|action\.ya?ml)$"
)
ZIZMOR_ARGS = ["--offline", "--no-config", "--no-ignores", "--persona", "auditor", "--format", "json", "--no-progress"]
# zizmor exits 0 with no findings and 10-14 when it has findings (by highest severity); anything else is an error
FINDINGS_EXIT_CODES = range(10, 15)
# environment variables never passed to zizmor (it would use a GitHub token for online audits)
SECRET_ENV = re.compile(r"TOKEN|SECRET|PASSWORD|KEY|CREDENTIAL|AUTH", re.I)
DEFAULT_TIMEOUT = 600
OFFLINE_NOTE = (
    "zizmor ran --offline: audits that need the GitHub API (impostor commits, known-vulnerable actions) do not run."
)
MAX_RAW = 32 << 20


def find_zizmor() -> str | None:
    """The zizmor executable installed beside this interpreter (the repo-risk venv), never one from PATH."""
    return shutil.which("zizmor", path=str(Path(sys.executable).parent))


def zizmor_env() -> dict:
    """The current environment without anything that looks like a credential."""
    env = {name: value for name, value in os.environ.items() if not SECRET_ENV.search(name)}
    env |= {"NO_COLOR": "1", "ZIZMOR_OFFLINE": "true"}
    return env


def _version(executable: str) -> str | None:
    try:
        completed = subprocess.run([executable, "--version"], capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return completed.stdout.decode("utf-8", "replace").strip()[:80] or None


def _relative(path: str, src: Path) -> str:
    """A finding's file path relative to the source tree, with forward slashes."""
    text = path.replace("\\", "/")
    root = str(src).replace("\\", "/").rstrip("/") + "/"
    if text.lower().startswith(root.lower()):
        text = text[len(root) :]
    return text.removeprefix("./")


def run_zizmor(executable: str, run: Run, timeout: int) -> dict:
    """Run zizmor over the source tree; the raw JSON goes to data/scanner_raw/zizmor.json."""
    command = [executable, *ZIZMOR_ARGS, str(run.src)]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            timeout=timeout,
            cwd=run.tmp_dir,
            env=zizmor_env(),
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"status": Status.TIMEOUT}
    except OSError as error:
        return {"status": Status.ERROR, "error": str(error)}
    stdout_text = completed.stdout.decode("utf-8", "replace")
    raw_dir = run.data_dir / "scanner_raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    raw_output = raw_dir / "zizmor.json"
    raw_output.write_text(stdout_text[:MAX_RAW], encoding="utf-8")
    record = {
        "exit_code": completed.returncode,
        "raw_output": raw_output.relative_to(run.root).as_posix(),
        "stderr_tail": completed.stderr.decode("utf-8", "replace")[-1500:],
    }
    try:
        report = json.loads(stdout_text) if stdout_text.strip() else []
    except ValueError:
        report = None
    if report is None or not (completed.returncode == 0 or completed.returncode in FINDINGS_EXIT_CODES):
        return {**record, "status": Status.FAILED}
    summary = summarise_zizmor(report)
    for finding in summary["findings"]:
        finding["file"] = _relative(finding["file"], run.src)
    return {**record, "status": Status.OK, **summary}


def worst_severity(by_severity: dict) -> str | None:
    """The most severe zizmor severity present, or None."""
    present = [name for name, count in by_severity.items() if count]
    return min(present, key=lambda name: ZIZMOR_SEVERITY_ORDER.get(name, 9), default=None)


@main_guard
def main() -> None:
    """Analyse the project's GitHub Actions files with zizmor and write data/workflows.json."""
    run = run_from_argv(__doc__)
    files = sorted(rel for rel in walk_files(run.src) if WORKFLOW_FILE.match(rel)) if run.src.is_dir() else []
    report: dict = {"engine": "zizmor", "workflow_files": files}
    executable = find_zizmor()
    if not files:
        report |= {"status": Status.SKIPPED, "reason": "no GitHub Actions files"}
    elif not executable:
        report |= {
            "status": Status.NOT_INSTALLED,
            "reason": "zizmor is not installed beside this Python; run the scripts with `uv run --locked`",
        }
    else:
        timeout = int(load_config().get("deep", {}).get("tool_timeout_seconds", DEFAULT_TIMEOUT))
        report |= {"version": _version(executable), **run_zizmor(executable, run, timeout)}
        if report["status"] == Status.OK:
            report["worst_severity"] = worst_severity(report["by_severity"])
    report["notes"] = OFFLINE_NOTE
    run.write("workflows.json", report)
    log(f"workflows: {len(files)} files, zizmor {report['status']}, worst={report.get('worst_severity')}")


if __name__ == "__main__":
    main()
