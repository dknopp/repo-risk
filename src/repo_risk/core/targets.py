"""Parsing the scan target."""

from __future__ import annotations

import re

GITHUB_RE = re.compile(
    r"^(?:https?://)?(?:www\.)?github\.com[/:]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?(?:[#?].*)?$"
)


def parse_github(url: str) -> tuple[str, str]:
    """Owner and repository name from a GitHub URL or an owner/name pair."""
    url = url.strip()
    match = GITHUB_RE.match(url) or re.match(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$", url)
    if not match:
        raise ValueError(f"not a GitHub repository URL: {url!r}")
    return match.group(1), match.group(2)
