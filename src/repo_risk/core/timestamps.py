"""ISO 8601 time helpers."""

from __future__ import annotations

import datetime as dt

from repo_risk.core.constants import SECONDS_PER_DAY


def now_iso() -> str:
    """The current UTC time in ISO 8601, to the second."""
    return dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat()


def parse_time(text: str | None) -> dt.datetime | None:
    """Parse an ISO 8601 timestamp (UTC when it has no zone); None when it is empty or invalid."""
    if not text:
        return None
    try:
        moment = dt.datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=dt.UTC)
    return moment


def days_between(start: str | None, end: str | None) -> float | None:
    """Days from start to end, or None when either is missing."""
    start_time, end_time = parse_time(start), parse_time(end)
    if not start_time or not end_time:
        return None
    return (end_time - start_time).total_seconds() / SECONDS_PER_DAY
