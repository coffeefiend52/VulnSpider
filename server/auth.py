"""
Request-level access control: a Host-header allowlist, and reading the
session token a request carries. Accounts and sessions live in accounts.py.

The Host allowlist stops DNS rebinding. A malicious page can point its own
hostname at 127.0.0.1 and then talk to this server as "same origin", which
CORS does nothing about; but its requests still carry *its* hostname in Host,
so they're refused before any session is even looked at.
"""

from __future__ import annotations

import os

COOKIE_NAME = "scanner_session"

_DEFAULT_ALLOWED_HOSTS = "localhost,127.0.0.1,[::1]"


def allowed_hosts() -> frozenset[str]:
    raw = os.environ.get("ALLOWED_HOSTS", _DEFAULT_ALLOWED_HOSTS)
    return frozenset(h.strip().lower() for h in raw.split(",") if h.strip())


def host_is_allowed(host_header: str | None, allowed: frozenset[str]) -> bool:
    """Check a Host header ("name" or "name:port") against *allowed* names."""
    if not host_header:
        return False
    host = host_header.strip().lower()
    if host.startswith("["):  # IPv6 literal, e.g. "[::1]:5000"
        name = host[: host.find("]") + 1] if "]" in host else host
    else:
        name = host.rsplit(":", 1)[0]
    return name in allowed


def presented_token(request) -> str | None:
    """The session token a request carries: the browser's cookie, or an
    ``Authorization: Bearer`` header for scripts."""
    header = request.headers.get("Authorization", "")
    scheme, _, value = header.partition(" ")
    if scheme.lower() == "bearer" and value.strip():
        return value.strip()
    return request.cookies.get(COOKIE_NAME)
