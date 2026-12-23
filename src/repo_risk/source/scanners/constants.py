"""Limits and arguments of the optional host scanners."""

from __future__ import annotations

# characters of a scanner's stdout kept; parsed JSON of this size or more is dropped from the record
MAX_OUT = 3 << 20
# malcontent exits 2 when it found something it rates high risk
MALCONTENT_OK = (0, 1, 2)
SECRETS_REPORT_ARGS = ["--report-format", "json"]
SECRETS_FLAGS = ["--no-banner", "--exit-code", "0", "--redact"]
DEFAULT_OK_CODES = (0, 1)
DEFAULT_TIMEOUT = 900
VERSION_TIMEOUT = 30
VERSION_CHARS = 120
MAX_JSON_LINES = 2000
MAX_SECRET_FINDINGS = 500
STDERR_TAIL = 1500
# the report betterleaks/gitleaks write in data/scanner_raw
SECRETS_REPORT = "secrets.json"
