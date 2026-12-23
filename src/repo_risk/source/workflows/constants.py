"""Fixed values of the workflows check (zizmor)."""

from __future__ import annotations

import re

from repo_risk.tools import Severity

WORKFLOW_FILE = re.compile(
    r"^(\.github/(workflows/[^/]+\.ya?ml|actions/.+/action\.ya?ml|dependabot\.ya?ml)|action\.ya?ml)$"
)
ZIZMOR_ARGS = ["--offline", "--no-config", "--no-ignores", "--persona", "auditor", "--format", "json", "--no-progress"]
# zizmor exits 0 with no findings and 10-14 when it has findings (by highest severity); anything else is an error
FINDINGS_EXIT_CODES = range(10, 15)
OFFLINE_NOTE = (
    "zizmor ran --offline: audits that need the GitHub API (impostor commits, known-vulnerable actions) do not run."
)
STDERR_TAIL = 1500
ZIZMOR_SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3, "Unknown": 4}
ZIZMOR_SEVERITIES: dict[str, Severity] = {
    "High": Severity.HIGH,
    "Medium": Severity.MEDIUM,
    "Low": Severity.LOW,
    "Informational": Severity.INFO,
}
