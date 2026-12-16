"""
Fetch and parse /robots.txt for a given base URL, and decide what it allows.

Matching follows RFC 9309 (the robots.txt standard):

* The rules that apply are the group(s) naming this crawler's user-agent
  token; only if there are none, the "*" group(s). Groups naming the same
  agent are combined.
* The longest matching rule wins, and Allow wins a tie with Disallow, so
  "Disallow: /admin" + "Allow: /admin/public" leaves /admin/public crawlable.
* "*" in a rule matches any run of characters, and a trailing "$" anchors the
  rule to the end of the path.
"""

from __future__ import annotations

import logging
import re
from functools import lru_cache

import requests

from crawler.url_utils import safe_get

logger = logging.getLogger(__name__)

# This crawler's product token, as robots.txt files name it ("User-agent:
# ai-web-crawler-security"). The User-Agent header sent is built from it.
USER_AGENT_TOKEN = "ai-web-crawler-security"

# Sent with every request the crawler makes. A user's own headers for the
# site (which may override these) are added only on the site's origin.
DEFAULT_HEADERS = {"User-Agent": f"{USER_AGENT_TOKEN}/1.0 (security scanner)"}


def _not_found(unreachable: bool = False) -> dict:
    return {
        "crawl_delay": None,
        "found": False,
        "raw": None,
        "rules": [],
        "sitemaps": [],
        "unreachable": unreachable,
    }


def _is_unreachable(error: requests.RequestException) -> bool:
    """RFC 9309 2.3.1: a 4xx means there's no robots.txt (crawl freely);
    a 5xx or no response at all means it's unreachable (crawl nothing)."""
    if isinstance(error, requests.HTTPError) and error.response is not None:
        return error.response.status_code >= 500
    return True


def fetch_robots_txt(
    base_url: str, headers: dict | None = None, user_agent: str = USER_AGENT_TOKEN
) -> dict:
    """
    Fetch and parse /robots.txt from *base_url*.

    *headers* are the user's own for the site (e.g. credentials): sent only
    to *base_url*'s origin, on top of DEFAULT_HEADERS.

    Returns a dict with:
      - found         (bool)        : whether the file was present and readable
      - raw           (str|None)    : raw file content
      - rules         (list[dict])  : one {user_agent, allowed, disallowed} per
                                      agent named in the file
      - sitemaps      (list[str])   : Sitemap: directive values
      - crawl_delay   (float|None)  : the Crawl-delay that applies to
                                      *user_agent* (its own group, else "*")
      - unreachable   (bool)        : the server errored (5xx) or didn't
                                      answer, so per RFC 9309 the whole site
                                      should be treated as disallowed
    """
    url = base_url.rstrip("/") + "/robots.txt"
    try:
        response = safe_get(
            url, headers=DEFAULT_HEADERS, origin_headers=headers, timeout=10
        )
        response.raise_for_status()
    except requests.RequestException as e:
        unreachable = _is_unreachable(e)
        logger.info(
            "robots.txt %s at %s: %s",
            "unreachable" if unreachable else "not found",
            url,
            e,
        )
        return _not_found(unreachable=unreachable)
    return parse_robots_txt(response.text, user_agent=user_agent)


def parse_robots_txt(raw: str, user_agent: str = USER_AGENT_TOKEN) -> dict:
    """Parse robots.txt content; see fetch_robots_txt for the result's shape."""
    groups: list[dict] = []
    sitemaps: list[str] = []
    current: dict | None = None
    # A User-agent line after rules starts a new group; consecutive
    # User-agent lines share one.
    in_rules = False

    for line in raw.splitlines():
        line = line.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()

        if key == "user-agent":
            if current is None or in_rules:
                current = {"agents": [], "allowed": [], "crawl_delay": None}
                current["disallowed"] = []
                groups.append(current)
                in_rules = False
            current["agents"].append(value)
        elif key in ("allow", "disallow"):
            if current is None:
                continue  # a rule before any User-agent belongs to no group
            in_rules = True
            if value:  # "Disallow:" with no path allows everything
                current["allowed" if key == "allow" else "disallowed"].append(value)
        elif key == "crawl-delay":
            if current is None:
                continue
            in_rules = True
            try:
                current["crawl_delay"] = float(value)
            except ValueError:
                pass
        elif key == "sitemap" and value:
            sitemaps.append(value)

    rules = [
        {
            "allowed": list(group["allowed"]),
            "disallowed": list(group["disallowed"]),
            "user_agent": agent,
        }
        for group in groups
        for agent in group["agents"]
    ]
    applicable = _applicable_groups(groups, user_agent)
    delays = [g["crawl_delay"] for g in applicable if g["crawl_delay"] is not None]
    return {
        "crawl_delay": delays[0] if delays else None,
        "found": True,
        "raw": raw,
        "rules": rules,
        "sitemaps": sitemaps,
        "unreachable": False,
    }


def _applicable_groups(groups: list[dict], user_agent: str) -> list[dict]:
    """The groups for *user_agent*, else the "*" groups (RFC 9309 2.2.1)."""
    token = user_agent.lower()
    own = [g for g in groups if any(a.lower() == token for a in g["agents"])]
    return own or [g for g in groups if "*" in g["agents"]]


@lru_cache(maxsize=1024)
def _compile(rule: str) -> re.Pattern:
    anchored = rule.endswith("$")
    body = rule[:-1] if anchored else rule
    pattern = ".*".join(re.escape(part) for part in body.split("*"))
    return re.compile(pattern + ("$" if anchored else ""))


def _match_length(rule: str, path: str) -> int:
    """Length of *rule* if it matches *path* (from the start), else -1."""
    return len(rule) if _compile(rule).match(path) else -1


def is_allowed(
    path: str, rules: list[dict], user_agent: str = USER_AGENT_TOKEN
) -> bool:
    """Whether robots.txt *rules* let *user_agent* fetch *path*.

    *path* should include any query string ("/search?q=x"), since rules can
    match on it. *rules* is the "rules" list from fetch_robots_txt.
    """
    if path == "/robots.txt":
        return True
    token = user_agent.lower()
    applicable = [r for r in rules if r["user_agent"].lower() == token] or [
        r for r in rules if r["user_agent"] == "*"
    ]
    best_allow = max(
        (_match_length(rule, path) for r in applicable for rule in r["allowed"]),
        default=-1,
    )
    best_disallow = max(
        (_match_length(rule, path) for r in applicable for rule in r["disallowed"]),
        default=-1,
    )
    return best_disallow == -1 or best_allow >= best_disallow
