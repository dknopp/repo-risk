"""The reputation check's searches: Hacker News, Stack Exchange, GitHub issues and Brave."""

from __future__ import annotations

import urllib.parse

from repo_risk.core import gh_get, http_request, safe_call
from repo_risk.project.reputation.constants import (
    BRAVE_SEARCH_URL,
    HN_SEARCH_URL,
    ISSUE_TERM_GROUPS,
    STACKEXCHANGE_SEARCH_URL,
)


def hacker_news(query: str, tags: str, count: int = 40) -> list:
    """Hacker News stories or comments matching query (Algolia search API)."""
    response = http_request(
        HN_SEARCH_URL + urllib.parse.urlencode({"query": query, "tags": tags, "hitsPerPage": count})
    )
    return [
        {
            "id": hit.get("objectID"),
            "type": "story" if tags == "story" else "comment",
            "title": hit.get("title") or hit.get("story_title"),
            "url": hit.get("url") or hit.get("story_url"),
            "hn_url": f"https://news.ycombinator.com/item?id={hit.get('objectID')}",
            "points": hit.get("points"),
            "num_comments": hit.get("num_comments"),
            "created_at": hit.get("created_at"),
            "excerpt": (hit.get("comment_text") or "")[:400] if tags == "comment" else None,
        }
        for hit in (response or {}).get("hits") or []
    ]


def stackexchange(query: str, site: str) -> list:
    """Stack Exchange questions matching query on one site."""
    response = http_request(
        STACKEXCHANGE_SEARCH_URL
        + urllib.parse.urlencode(
            {"q": query, "site": site, "order": "desc", "sort": "relevance", "pagesize": 15, "filter": "default"}
        )
    )
    return [
        {
            "title": item.get("title"),
            "url": item.get("link"),
            "score": item.get("score"),
            "answers": item.get("answer_count"),
            "created": item.get("creation_date"),
            "tags": item.get("tags"),
        }
        for item in (response or {}).get("items") or []
    ]


def issue_search(full_name: str) -> list:
    """Issues in the repo that mention security, compromise or abandonment terms."""
    seen, issues = set(), []
    for group in ISSUE_TERM_GROUPS:
        query = f"repo:{full_name} is:issue ({' OR '.join(group)})"
        response = gh_get("/search/issues", {"q": query, "per_page": 30, "sort": "updated"})
        for issue in (response or {}).get("items") or []:
            if issue.get("number") in seen:
                continue
            seen.add(issue.get("number"))
            issues.append(
                {
                    "number": issue.get("number"),
                    "title": issue.get("title"),
                    "state": issue.get("state"),
                    "url": issue.get("html_url"),
                    "comments": issue.get("comments"),
                    "created_at": issue.get("created_at"),
                    "author": (issue.get("user") or {}).get("login"),
                    "reactions": (issue.get("reactions") or {}).get("total_count"),
                    "matched": group,
                }
            )
    return issues


def brave(query: str, key: str) -> list:
    """Brave Search web results for query."""
    response = http_request(
        BRAVE_SEARCH_URL + urllib.parse.urlencode({"q": query, "count": 15}),
        headers={"X-Subscription-Token": key, "Accept": "application/json"},
    )
    return [
        {
            "title": web_result.get("title"),
            "url": web_result.get("url"),
            "snippet": (web_result.get("description") or "")[:300],
            "age": web_result.get("age"),
        }
        for web_result in ((response or {}).get("web") or {}).get("results") or []
    ]


def hacker_news_hits(full_name: str, name: str, package_names: list, errors: list) -> list:
    """Hacker News hits on the repo, project and package names, then on the name with concern words."""
    seen, hits = set(), []
    queries = (f"github.com/{full_name}", f'"{name}"', *(f'"{package}"' for package in package_names[:3]))
    searches = [(query, tag) for query in queries for tag in ("story", "comment")]
    for query, tag in searches:
        for hit in safe_call(hacker_news, query, tag, errors=errors, label="Hacker News") or []:
            if hit["id"] not in seen:
                seen.add(hit["id"])
                hits.append(hit)
    for query in (f'"{name}" malware', f'"{name}" compromised', f'"{name}" vulnerability'):
        for hit in safe_call(hacker_news, query, "story", 15, errors=errors, label="Hacker News concerns") or []:
            if hit["id"] not in seen:
                seen.add(hit["id"])
                hit["concern_query"] = query
                hits.append(hit)
    return hits


def brave_hits(settings: dict, key: str, full_name: str, name: str, errors: list) -> list:
    """Brave results for the project name with its owner, concern words and optionally Reddit."""
    queries = [
        f'"{name}" github {full_name.split("/", maxsplit=1)[0]}',
        f'"{name}" malware OR compromised OR backdoor',
    ]
    if settings.get("reddit_via_web_search", True):
        queries.append(f'site:reddit.com "{name}"')
    return [
        dict(web_result, query=query)
        for query in queries
        for web_result in safe_call(brave, query, key, errors=errors, label="Brave") or []
    ]
