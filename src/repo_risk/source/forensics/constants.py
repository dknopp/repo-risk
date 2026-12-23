"""Constants of the repo-forensics check."""

from __future__ import annotations

LICENSE_NOTICE = (
    "repo-forensics is licensed PolyForm Noncommercial 1.0.0. Non-commercial use is permitted; "
    'commercial use requires a license from its author. Set forensics_engine to "native" in '
    "~/.repo-risk/config.json for commercial work unless you hold such a license."
)
SCRIPT_NAME = "run_forensics.sh"
# repo-forensics exit codes that mean it ran: 0 no findings, 1 findings, 2 "do not install"
COMPLETED_EXIT_CODES = (0, 1, 2)
EXIT_MEANINGS = {0: "no findings", 2: "tool verdict: do not install"}
# the first two command words are the interpreter and the script: report their names, not paths
PROGRAM_WORDS = 2
DEFAULT_TIMEOUT = 900
TEXT_EXCERPT_CHARS = 20000
STDERR_TAIL = 1500
NOT_FOUND_DETAIL = (
    "repo-forensics not found (config repo_forensics.path, REPO_FORENSICS_HOME, ~/.claude/plugins, PATH)."
)
NO_BASH_DETAIL = "bash not found to run run_forensics.sh (install Git for Windows)"
# values of forensics_engine
NATIVE = "native"
REQUIRED = "repo-forensics"
# the raw output file in data/scanner_raw
RAW_FILE = "repo-forensics.out"
