"""Fixed values shared across the core modules."""

from __future__ import annotations

USER_AGENT = "repo-risk/0.2 (open-source due-diligence scanner)"

HTTP_FORBIDDEN = 403
HTTP_RETRYABLE = (429, 502, 503, 504)
MAX_RETRY_WAIT = 120
SECONDS_PER_DAY = 86400.0
# Paths longer than this need the \\?\ prefix on Windows
WINDOWS_LONG_PATH = 240
# Share of non-text bytes above which content that is not valid UTF-8 counts as binary
BINARY_SHARE = 0.30
