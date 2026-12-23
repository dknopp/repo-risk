"""Scoring of commits into review signals, and the authors of the review window."""

from __future__ import annotations

import datetime as dt
from collections import Counter, defaultdict

from repo_risk.core import parse_time
from repo_risk.history.constants import LATE_COMMIT_DAYS, NEW_BINARY, SENSITIVE, SIGNAL_THRESHOLD, WEBFLOW, WEIGHT


def categorize(path: str) -> list[str]:
    """The sensitive-path categories a file path falls into."""
    return [name for name, pattern in SENSITIVE if pattern.search(path)]


class Triage:
    """Scores commits oldest first, so each author's signing history accumulates."""

    def __init__(self, commits: list[dict], seen: dict, window_start: dt.datetime | None, now: dt.datetime) -> None:
        self.seen, self.window_start, self.now = seen, window_start, now
        self.by_sha = {commit["sha"]: commit for commit in commits}
        self.signed_before: dict = defaultdict(bool)

    @staticmethod
    def _categories(commit: dict) -> Counter:
        categories = Counter()
        for changed in commit["files"]:
            for category in categorize(changed["path"]):
                categories[category] += 1
            if changed["status"] == "A" and NEW_BINARY.search(changed["path"]):
                categories["new_binary_file"] += 1
        return categories

    def _date_reasons(self, commit: dict) -> tuple[int, list[str]]:
        score, reasons = 0, []
        authored, committed = parse_time(commit["author_date"]), parse_time(commit["commit_date"])
        if committed and committed > self.now + dt.timedelta(days=1):
            score += 3
            reasons.append("commit date is in the future")
        if authored and committed and (committed - authored).days > LATE_COMMIT_DAYS:
            score += 1
            reasons.append(f"authored {(committed - authored).days} days before it was committed")
        for parent_sha in commit["parents"][:1]:
            parent = self.by_sha.get(parent_sha)
            parent_date = parse_time(parent["commit_date"]) if parent else None
            if committed and parent_date and parent_date - committed > dt.timedelta(days=1):
                score += 2
                reasons.append("commit dated earlier than its parent (clock skew or rewritten history)")
        return score, reasons

    def score(self, commit: dict) -> int:
        """Annotate the commit with its categories, score and reasons; return the score."""
        email = commit["author_email"].lower()
        committer_email = commit["committer_email"].lower()
        categories = self._categories(commit)
        commit["sensitive_categories"] = dict(categories)
        score = sum(WEIGHT.get(category, 2) for category in categories)
        reasons = [f"touches {category} ({count})" for category, count in categories.items()]
        first = (self.seen.get("first") or {}).get(email)
        commit["author_first_commit"] = first
        newcomer = bool(first and self.window_start and parse_time(first) and parse_time(first) >= self.window_start)
        if newcomer and categories:
            score += 3
            reasons.append("first-time author (first commit inside the review window) changing sensitive paths")
        if (
            committer_email not in WEBFLOW
            and committer_email != email
            and commit["committer_name"] != commit["author_name"]
        ):
            score += 1
            reasons.append(f"author {commit['author_name']} differs from committer {commit['committer_name']}")
        date_score, date_reasons = self._date_reasons(commit)
        score += date_score
        reasons += date_reasons
        if commit["verified"] and committer_email not in WEBFLOW:
            self.signed_before[email] = True  # the author's own signature, not GitHub's web-flow key
        elif commit["verified"] is False and self.signed_before[email]:
            score += 3
            reasons.append(
                "unverified commit from an author whose earlier commits were verified "
                f"({commit['verification_reason']})"
            )
        commit["triage_score"] = score
        commit["triage_reasons"] = reasons
        return score


def triage_signals(commits: list[dict], verification: dict, seen: dict, now: dt.datetime) -> list:
    """Annotate the commits (newest first) with verification and score; return the signals, riskiest first."""
    window_start = parse_time(commits[-1]["commit_date"]) if commits else now
    triage = Triage(commits, seen, window_start, now)
    signals = []
    for commit in reversed(commits):  # oldest first, so signing history accumulates
        verified = verification.get(commit["sha"], {})
        commit["verified"] = verified.get("verified")
        commit["verification_reason"] = verified.get("reason")
        commit["author_login"] = verified.get("author_login")
        commit["committer_login"] = verified.get("committer_login")
        score = triage.score(commit)
        if score >= SIGNAL_THRESHOLD:
            signals.append(
                {
                    "sha": commit["sha"],
                    "date": commit["commit_date"],
                    "author": commit["author_name"],
                    "login": commit["author_login"],
                    "subject": commit["subject"],
                    "score": score,
                    "reasons": commit["triage_reasons"],
                }
            )
    signals.sort(key=lambda signal: (-signal["score"], signal["date"] or ""))
    return signals


def author_rows(commits: list[dict], seen: dict) -> list:
    """The review window's most active authors, with their whole-history first commit and total."""
    authors = Counter()
    for commit in commits:
        authors[(commit["author_name"], commit["author_email"].lower(), commit.get("author_login"))] += 1
    return [
        {
            "name": name,
            "email_domain": email.split("@")[-1],
            "login": login,
            "commits_in_window": count,
            "first_commit": (seen.get("first") or {}).get(email),
            "total_commits": (seen.get("total") or {}).get(email, 0),
        }
        for (name, email, login), count in authors.most_common(60)
    ]
