"""
SQLite persistence for scans and the per-target checklist.

Every finding from every scan is stored as an observation (rule hits and LLM
findings side by side), with the page it was seen on. The checklist has one
item per distinct issue on a target, keyed by a fingerprint that leaves the
page out, so an issue seen on many pages is one item (listing those pages),
and re-scanning the same target updates existing items and keeps any status
or notes you've already recorded.

A scan is saved as it runs: start_scan creates it as "running", each stream
event is stored by record_event (so the scan can be shown again later, see
get_scan_results), and finish_scan sets the outcome and updates the
checklist. A scan whose server died mid-way stops sending heartbeats and is
marked "interrupted" (expire_stale_scans), keeping what it had found.

Targets belong to an account (see accounts.py), so each user has their own
targets, scans and checklist. Databases from before accounts existed are
migrated in place; their targets have no owner until the first account is
created, which then claims them.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import zlib
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

from analysis.certificate_analysis import (
    certificate_findings,
    certificate_was_examined,
)

DB_PATH = os.environ.get("SCAN_DB_PATH", "scans.sqlite3")

CHECKLIST_STATUSES = ("open", "confirmed", "false_positive", "fixed")

# "stopped": the client went away mid-scan (Stop scan, closed tab).
# "interrupted": the server stopped mid-scan (restart, crash); see
# expire_stale_scans.
SCAN_STATUSES = ("running", "complete", "failed", "stopped", "interrupted")

# How often a running scan records that it's still alive, and how long
# without that before it counts as interrupted.
HEARTBEAT_SECONDS = 30
_STALE_AFTER = timedelta(seconds=HEARTBEAT_SECONDS * 4)

_SEVERITY_RANK = {"critical": 4, "high": 3, "info": 0, "low": 1, "medium": 2}

# The site as a whole rather than one of its pages. Certificate observations
# are recorded at this path, and a scan that examined the certificate gets a
# scan_page row for it, so freshness ("missing" vs "not rechecked") works for
# the certificate the same way it does for pages. Never shown as a page.
_SITE_PATH = ""
CERTIFICATE_RESOURCE = "tls-certificate"

_TARGET_TABLE = """
CREATE TABLE IF NOT EXISTS {name} (
    id INTEGER PRIMARY KEY,
    user_id INTEGER REFERENCES account(id),
    base_url TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (user_id, base_url)
);
"""

_CHECKLIST_TABLE = """
CREATE TABLE IF NOT EXISTS checklist_item (
    target_id INTEGER NOT NULL REFERENCES target(id),
    fingerprint TEXT NOT NULL,
    kind TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT 'page',
    resource TEXT NOT NULL DEFAULT 'page',
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    notes TEXT NOT NULL DEFAULT '',
    first_seen_scan_id INTEGER NOT NULL REFERENCES scan(id),
    last_seen_scan_id INTEGER NOT NULL REFERENCES scan(id),
    PRIMARY KEY (target_id, fingerprint)
);
"""

_SCHEMA = (
    """
CREATE TABLE IF NOT EXISTS account (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS session (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
"""
    + _TARGET_TABLE.format(name="target")
    + """

CREATE TABLE IF NOT EXISTS scan (
    id INTEGER PRIMARY KEY,
    target_id INTEGER NOT NULL REFERENCES target(id),
    started_at TEXT NOT NULL,
    finished_at TEXT,
    options TEXT NOT NULL,
    status TEXT NOT NULL,
    page_count INTEGER,
    skipped_count INTEGER,
    heartbeat_at TEXT,
    results_stored INTEGER NOT NULL DEFAULT 0
);

-- The scan's stream events (page, skipped, done) as sent to the client,
-- zlib-compressed JSON, so a finished or running scan can be shown again.
CREATE TABLE IF NOT EXISTS scan_event (
    scan_id INTEGER NOT NULL REFERENCES scan(id),
    seq INTEGER NOT NULL,
    type TEXT NOT NULL,
    payload BLOB NOT NULL,
    PRIMARY KEY (scan_id, seq)
);

CREATE TABLE IF NOT EXISTS observation (
    id INTEGER PRIMARY KEY,
    scan_id INTEGER NOT NULL REFERENCES scan(id),
    fingerprint TEXT NOT NULL,
    source TEXT NOT NULL,
    page_path TEXT NOT NULL,
    resource TEXT NOT NULL,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    line INTEGER,
    snippet TEXT NOT NULL,
    severity TEXT NOT NULL,
    description TEXT NOT NULL,
    recommendation TEXT NOT NULL
);

"""
    + _CHECKLIST_TABLE
    + """

-- Every page a scan analysed, findings or not, so a later scan can tell
-- "rechecked and gone" from "never revisited" (see list_checklist).
CREATE TABLE IF NOT EXISTS scan_page (
    scan_id INTEGER NOT NULL REFERENCES scan(id),
    path TEXT NOT NULL,
    PRIMARY KEY (scan_id, path)
);

CREATE INDEX IF NOT EXISTS scan_target_id ON scan(target_id);
CREATE INDEX IF NOT EXISTS observation_scan_fingerprint
    ON observation(scan_id, fingerprint);
CREATE INDEX IF NOT EXISTS target_user_id ON target(user_id);
CREATE INDEX IF NOT EXISTS session_user_id ON session(user_id);
"""
)


def _now() -> str:
    return datetime.now(UTC).isoformat()


@contextmanager
def _connect(path: str | None = None) -> Iterator[sqlite3.Connection]:
    """Open a connection, commit (or roll back) on exit, and always close it.

    sqlite3's own context manager only handles the transaction, not closing.
    """
    conn = sqlite3.connect(path or DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def _migrate_target_ownership(conn: sqlite3.Connection) -> None:
    """Add target.user_id to a database created before accounts existed.

    SQLite can't change a UNIQUE constraint in place (base_url was unique on
    its own; now it's unique per user), so the table is rebuilt. Foreign keys
    are switched off for the rebuild so dropping the old table doesn't trip
    the scan/checklist references, which follow the rename to the new table.
    """
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(target)")}
    if not columns or "user_id" in columns:
        return
    conn.execute("PRAGMA foreign_keys = OFF")
    try:
        conn.executescript(
            "BEGIN;"
            + _TARGET_TABLE.format(name="target_new")
            + "INSERT INTO target_new (id, user_id, base_url, created_at) "
            "SELECT id, NULL, base_url, created_at FROM target;"
            "DROP TABLE target;"
            "ALTER TABLE target_new RENAME TO target;"
            "COMMIT;"
        )
        problems = conn.execute("PRAGMA foreign_key_check").fetchall()
        if problems:
            raise RuntimeError(f"target migration broke foreign keys: {problems}")
    finally:
        conn.execute("PRAGMA foreign_keys = ON")


# When old items merge into one, the status kept is the first of these any of
# them has: a confirmed issue on one page outweighs "fixed" on another.
_STATUS_MERGE_ORDER = ("confirmed", "fixed", "false_positive", "open")


def _observation_identity(base_url: str, obs) -> tuple[str, str, str]:
    """(fingerprint, scope, resource) of a stored observation, as it would be
    identified today; mirrors _observations_from_page."""
    if obs["source"] == "llm":
        key_kind, key_text = "llm", _llm_anchor(obs["snippet"])
    else:
        key_kind, key_text = obs["kind"], obs["snippet"]
    fingerprint = _fingerprint(base_url, obs["resource"], key_kind, key_text)
    return fingerprint, _observation_scope(obs), obs["resource"]


def _observation_scope(obs) -> str:
    """The checklist scope of a stored observation; mirrors
    _observations_from_page."""
    if obs["source"] == "rule" and obs["kind"] in ("header", "cookie", "certificate"):
        return "site"
    return "page" if obs["resource"] == "page" else "script"


def _merge_items(items: list[dict]) -> dict:
    worst = max(items, key=lambda i: _SEVERITY_RANK.get(i["severity"], 0))
    statuses = {i["status"] for i in items}
    notes = []
    for item in items:
        if item["notes"] and item["notes"] not in notes:
            notes.append(item["notes"])
    return {
        **worst,
        "first_seen_scan_id": min(i["first_seen_scan_id"] for i in items),
        "last_seen_scan_id": max(i["last_seen_scan_id"] for i in items),
        "notes": "\n\n".join(notes),
        "status": next(
            (s for s in _STATUS_MERGE_ORDER if s in statuses), worst["status"]
        ),
    }


def _migrate_checklist_scope(conn: sqlite3.Connection) -> None:
    """Convert checklist items from one-per-page to one-per-issue.

    Items used to be keyed by page (and LLM items by the model's wording), so
    one issue could be many items. Every stored observation is re-identified
    with today's fingerprint, and the old items it belonged to are merged
    into one, keeping the strongest status, all notes, and the worst
    severity. Nothing is deleted, so targets that can no longer be rescanned
    (e.g. short-lived lab machines) keep their whole checklist.
    """
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(checklist_item)")}
    if not columns or "scope" in columns:
        return

    # Old (target, fingerprint) -> new identity, from the observations.
    identity: dict[tuple[int, str], tuple[str, str, str]] = {}
    observations = conn.execute(
        "SELECT o.id, o.fingerprint, o.source, o.resource, o.kind, o.snippet, "
        "s.target_id, t.base_url FROM observation o "
        "JOIN scan s ON s.id = o.scan_id JOIN target t ON t.id = s.target_id"
    ).fetchall()
    for obs in observations:
        new = _observation_identity(obs["base_url"], obs)
        identity[(obs["target_id"], obs["fingerprint"])] = new
        conn.execute(
            "UPDATE observation SET fingerprint = ? WHERE id = ?", (new[0], obs["id"])
        )

    groups: dict[tuple[int, str], list[dict]] = {}
    for row in conn.execute("SELECT * FROM checklist_item").fetchall():
        item = dict(row)
        # An item with no observations can't be re-identified; keep it as is.
        fingerprint, scope, resource = identity.get(
            (item["target_id"], item["fingerprint"]),
            (item["fingerprint"], "page", "page"),
        )
        item.update(fingerprint=fingerprint, resource=resource, scope=scope)
        groups.setdefault((item["target_id"], fingerprint), []).append(item)

    conn.execute("DROP TABLE checklist_item")
    conn.execute(_CHECKLIST_TABLE)
    for items in groups.values():
        merged = _merge_items(items)
        conn.execute(
            "INSERT INTO checklist_item (target_id, fingerprint, kind, scope, "
            "resource, title, severity, status, notes, first_seen_scan_id, "
            "last_seen_scan_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                merged["target_id"],
                merged["fingerprint"],
                merged["kind"],
                merged["scope"],
                merged["resource"],
                merged["title"],
                merged["severity"],
                merged["status"],
                merged["notes"],
                merged["first_seen_scan_id"],
                merged["last_seen_scan_id"],
            ),
        )
    conn.commit()


def _migrate_scan_counts(conn: sqlite3.Connection) -> None:
    """Add scan.page_count/skipped_count; older scans keep NULL (unknown)."""
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(scan)")}
    if not columns or "page_count" in columns:
        return
    conn.executescript(
        "BEGIN;"
        "ALTER TABLE scan ADD COLUMN page_count INTEGER;"
        "ALTER TABLE scan ADD COLUMN skipped_count INTEGER;"
        "COMMIT;"
    )


def _migrate_scan_progress(conn: sqlite3.Connection) -> None:
    """Add scan.heartbeat_at/results_stored. Older scans were recorded only
    once finished and kept no results, so they get NULL and 0."""
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(scan)")}
    if not columns or "results_stored" in columns:
        return
    conn.executescript(
        "BEGIN;"
        "ALTER TABLE scan ADD COLUMN heartbeat_at TEXT;"
        "ALTER TABLE scan ADD COLUMN results_stored INTEGER NOT NULL DEFAULT 0;"
        "COMMIT;"
    )


def init_db(path: str | None = None) -> None:
    with _connect(path) as conn:
        _migrate_target_ownership(conn)
        _migrate_checklist_scope(conn)
        _migrate_scan_counts(conn)
        _migrate_scan_progress(conn)
        conn.executescript(_SCHEMA)


def _fingerprint(base_url: str, resource: str, kind: str, snippet: str) -> str:
    """Identify one issue on a target, independent of which page showed it.

    The page isn't part of the key: a missing header, a bug in a shared
    script, or a line repeated by a layout template is one checklist item,
    and the pages it was seen on are listed with it (see list_checklist).
    """
    normalized = " ".join(snippet.split())
    key = "\x1f".join([base_url, resource, kind, normalized])
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


_ANCHOR_MAX_CHARS = 200


def _llm_anchor(content: str) -> str:
    """The text that identifies an LLM finding: its first non-blank line."""
    for line in content.splitlines():
        if line.strip():
            return " ".join(line.split())[:_ANCHOR_MAX_CHARS]
    return ""


def _first_line(lines) -> int | None:
    first = lines[0] if isinstance(lines, list) and lines else lines
    return first if isinstance(first, int) and not isinstance(first, bool) else None


def _group_llm_findings(page: dict) -> dict[tuple[str, str], list[dict]]:
    groups: dict[tuple[str, str], list[dict]] = {}
    for finding in page.get("code_analysis", []):
        if not finding.get("vulnerabilities"):
            continue
        key = (finding.get("source", "page"), _llm_anchor(finding["content"]))
        groups.setdefault(key, []).append(finding)
    return groups


def _header_snippet(header: dict) -> str:
    state = header["value"] if header["present"] else "missing"
    return f"{header['header']}: {state}"


def _cookie_snippet(cookie: dict, issue: dict) -> str:
    return f"{cookie['name']} lacks {issue['attribute']}"


def annotate_fingerprints(base_url: str, page: dict) -> dict:
    """A copy of *page* whose findings carry the fingerprint of the checklist
    item they belong to, so the client can show what was already decided
    about them. Mirrors the identities _observations_from_page gives them;
    LLM findings without vulnerabilities aren't checklist items and get none.
    """

    def fingerprint(resource, kind, text):
        return _fingerprint(base_url, resource, kind, text)

    annotated = dict(page)
    if "code_analysis" in page:
        annotated["code_analysis"] = [
            (
                {
                    **f,
                    "fingerprint": fingerprint(
                        f.get("source", "page"),
                        "llm",
                        _llm_anchor(f.get("content", "")),
                    ),
                }
                if f.get("vulnerabilities")
                else f
            )
            for f in page["code_analysis"]
        ]
    if "prefilter_candidates" in page:
        annotated["prefilter_candidates"] = [
            {**c, "fingerprint": fingerprint(c["source"], c["kind"], c["snippet"])}
            for c in page["prefilter_candidates"]
        ]
    if "header_analysis" in page:
        annotated["header_analysis"] = [
            {**h, "fingerprint": fingerprint("page", "header", _header_snippet(h))}
            for h in page["header_analysis"]
        ]
    if "cookie_analysis" in page:
        annotated["cookie_analysis"] = [
            {
                **cookie,
                "issues": [
                    {
                        **issue,
                        "fingerprint": fingerprint(
                            "page", "cookie", _cookie_snippet(cookie, issue)
                        ),
                    }
                    for issue in cookie["issues"]
                ],
            }
            for cookie in page["cookie_analysis"]
        ]
    return annotated


def _observations_from_page(base_url: str, page: dict) -> list[dict]:
    path = page["path"]
    observations: list[dict] = []

    def add(
        source,
        resource,
        kind,
        title,
        line,
        snippet,
        severity,
        description,
        recommendation,
        fingerprint_key=None,
        scope=None,
    ):
        # fingerprint_key is (kind, text) when the identity of the finding
        # isn't simply its kind and snippet (see the LLM findings below).
        key_kind, key_text = fingerprint_key or (kind, snippet)
        observations.append(
            {
                "description": description,
                "fingerprint": _fingerprint(base_url, resource, key_kind, key_text),
                "kind": kind,
                "line": line,
                "page_path": path,
                "recommendation": recommendation,
                "resource": resource,
                # "site" for response-level findings; otherwise where the
                # code lives: the page's own HTML, or a linked script.
                "scope": scope or ("page" if resource == "page" else "script"),
                "severity": severity,
                "snippet": snippet,
                "source": source,
                "title": title,
            }
        )

    for c in page.get("prefilter_candidates", []):
        add(
            "rule",
            c["source"],
            c["kind"],
            c["rule_id"],
            c["line"],
            c["snippet"],
            c["severity"],
            c["description"],
            c["recommendation"],
        )

    # LLM findings are identified by the first source line they point at,
    # not by the model's wording or its "type" label, which both vary between
    # runs. Their content is the real source wherever anchoring found it (see
    # analysis/anchoring.py), so that line is stable across rescans. Findings
    # that land on the same line in one scan become one checklist item.
    for (resource, anchor), group in _group_llm_findings(page).items():
        vulns = [v for f in group for v in f["vulnerabilities"]]
        worst = max(vulns, key=lambda v: _SEVERITY_RANK.get(v["severity"], 0))
        lead = group[0]
        add(
            "llm",
            resource,
            lead["type"],
            f"{lead['type']}: {worst['description'][:80]}",
            _first_line(lead.get("lines")),
            lead["content"],
            worst["severity"],
            "; ".join(v["description"] for v in vulns),
            "; ".join(v["recommendation"] for v in vulns),
            fingerprint_key=("llm", anchor),
        )

    for h in page.get("header_analysis", []):
        state = h["value"] if h["present"] else "missing"
        add(
            "rule",
            "page",
            "header",
            f"{h['header']} {state}",
            None,
            _header_snippet(h),
            h["severity"],
            h["description"],
            h["recommendation"],
            scope="site",
        )

    for cookie in page.get("cookie_analysis", []):
        for issue in cookie["issues"]:
            add(
                "rule",
                "page",
                "cookie",
                f"Cookie {cookie['name']} lacks {issue['attribute']}",
                None,
                _cookie_snippet(cookie, issue),
                issue["severity"],
                issue["description"],
                issue["recommendation"],
                scope="site",
            )

    return observations


def _observations_from_certificate(base_url: str, certificate: dict | None):
    return [
        {
            "description": f["description"],
            "fingerprint": _fingerprint(
                base_url, CERTIFICATE_RESOURCE, "certificate", f["key"]
            ),
            "kind": "certificate",
            "line": None,
            "page_path": _SITE_PATH,
            "recommendation": f["recommendation"],
            "resource": CERTIFICATE_RESOURCE,
            "scope": "site",
            "severity": f["severity"],
            "snippet": f["key"],
            "source": "rule",
            "title": f["title"],
        }
        for f in certificate_findings(certificate)
    ]


def _get_or_create_target(conn: sqlite3.Connection, user_id: int, base_url: str) -> int:
    row = conn.execute(
        "SELECT id FROM target WHERE user_id = ? AND base_url = ?",
        (user_id, base_url),
    ).fetchone()
    if row:
        return row["id"]
    cur = conn.execute(
        "INSERT INTO target (user_id, base_url, created_at) VALUES (?, ?, ?)",
        (user_id, base_url, _now()),
    )
    return cur.lastrowid


def target_belongs_to(target_id: int, user_id: int, path: str | None = None) -> bool:
    with _connect(path) as conn:
        row = conn.execute(
            "SELECT 1 FROM target WHERE id = ? AND user_id = ?", (target_id, user_id)
        ).fetchone()
    return row is not None


def scan_belongs_to(scan_id: int, user_id: int, path: str | None = None) -> bool:
    with _connect(path) as conn:
        row = conn.execute(
            "SELECT 1 FROM scan s JOIN target t ON t.id = s.target_id "
            "WHERE s.id = ? AND t.user_id = ?",
            (scan_id, user_id),
        ).fetchone()
    return row is not None


def start_scan(
    user_id: int,
    base_url: str,
    options: dict,
    *,
    path: str | None = None,
    started_at: str | None = None,
) -> tuple[int, int]:
    """Create a running scan, ready for record_event; returns (scan id,
    target id). The checklist isn't touched until finish_scan."""
    now = _now()
    with _connect(path) as conn:
        target_id = _get_or_create_target(conn, user_id, base_url)
        cur = conn.execute(
            "INSERT INTO scan (target_id, started_at, options, status, page_count, "
            "skipped_count, heartbeat_at, results_stored) "
            "VALUES (?, ?, ?, 'running', 0, 0, ?, 1)",
            (target_id, started_at or now, json.dumps(options), now),
        )
        return cur.lastrowid, target_id


def touch_scan(scan_id: int, path: str | None = None) -> None:
    """Record that a running scan is still alive (see expire_stale_scans)."""
    with _connect(path) as conn:
        conn.execute(
            "UPDATE scan SET heartbeat_at = ? WHERE id = ? AND status = 'running'",
            (_now(), scan_id),
        )


def record_event(
    scan_id: int, base_url: str, event: dict, path: str | None = None
) -> None:
    """Store one stream event of a running scan, and what it found.

    *event* is a "page", "skipped" or "done" event as sent to the client.
    """
    with _connect(path) as conn:
        _store_event(conn, scan_id, event)
        if event["type"] == "page":
            page = event["page"]
            _store_observations(conn, scan_id, _observations_from_page(base_url, page))
            conn.execute(
                "INSERT OR IGNORE INTO scan_page (scan_id, path) VALUES (?, ?)",
                (scan_id, page["path"]),
            )
            conn.execute(
                "UPDATE scan SET page_count = page_count + 1 WHERE id = ?", (scan_id,)
            )
        elif event["type"] == "skipped":
            conn.execute(
                "UPDATE scan SET skipped_count = skipped_count + 1 WHERE id = ?",
                (scan_id,),
            )
        elif event["type"] == "done":
            _store_certificate(conn, scan_id, base_url, event.get("certificate"))
        conn.execute(
            "UPDATE scan SET heartbeat_at = ? WHERE id = ? AND status = 'running'",
            (_now(), scan_id),
        )


def finish_scan(scan_id: int, status: str, path: str | None = None) -> None:
    """Set a scan's outcome and bring the target's checklist up to date
    with everything it found, however far it got."""
    if status not in SCAN_STATUSES or status == "running":
        raise ValueError(f"not a finished scan status: {status}")
    with _connect(path) as conn:
        conn.execute(
            "UPDATE scan SET status = ?, finished_at = ? WHERE id = ?",
            (status, _now(), scan_id),
        )
        _update_checklist(conn, scan_id)


def expire_stale_scans(path: str | None = None) -> None:
    """Mark running scans that stopped sending heartbeats as interrupted.

    That happens when the server process died mid-scan, so the scan's own
    finish_scan never ran. Their checklist updates are applied now. Done
    lazily, when scans are read, rather than at startup: with several
    workers, one starting up can't tell another's live scans from dead ones.
    """
    cutoff = (datetime.now(UTC) - _STALE_AFTER).isoformat()
    with _connect(path) as conn:
        expired = conn.execute(
            "UPDATE scan SET status = 'interrupted', finished_at = heartbeat_at "
            "WHERE status = 'running' AND heartbeat_at < ? RETURNING id",
            (cutoff,),
        ).fetchall()
        for row in expired:
            _update_checklist(conn, row["id"])


def _store_event(conn: sqlite3.Connection, scan_id: int, event: dict) -> None:
    (seq,) = conn.execute(
        "SELECT COALESCE(MAX(seq), 0) + 1 FROM scan_event WHERE scan_id = ?",
        (scan_id,),
    ).fetchone()
    payload = zlib.compress(json.dumps(event).encode("utf-8"))
    conn.execute(
        "INSERT INTO scan_event (scan_id, seq, type, payload) VALUES (?, ?, ?, ?)",
        (scan_id, seq, event["type"], payload),
    )


def _store_observations(
    conn: sqlite3.Connection, scan_id: int, observations: list[dict]
) -> None:
    conn.executemany(
        "INSERT INTO observation (scan_id, fingerprint, source, page_path, "
        "resource, kind, title, line, snippet, severity, description, "
        "recommendation) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                scan_id,
                obs["fingerprint"],
                obs["source"],
                obs["page_path"],
                obs["resource"],
                obs["kind"],
                obs["title"],
                obs["line"],
                obs["snippet"],
                obs["severity"],
                obs["description"],
                obs["recommendation"],
            )
            for obs in observations
        ],
    )


def _store_certificate(
    conn: sqlite3.Connection, scan_id: int, base_url: str, certificate: dict | None
) -> None:
    _store_observations(
        conn, scan_id, _observations_from_certificate(base_url, certificate)
    )
    if certificate_was_examined(certificate):
        conn.execute(
            "INSERT OR IGNORE INTO scan_page (scan_id, path) VALUES (?, ?)",
            (scan_id, _SITE_PATH),
        )


def _update_checklist(conn: sqlite3.Connection, scan_id: int) -> None:
    """Upsert one checklist item per issue the scan saw, not per sighting:
    an issue seen on many pages keeps the worst severity any of them
    reported. Status and notes already recorded are kept. Safe to repeat."""
    (target_id,) = conn.execute(
        "SELECT target_id FROM scan WHERE id = ?", (scan_id,)
    ).fetchone()
    issues: dict[str, sqlite3.Row] = {}
    for obs in conn.execute(
        "SELECT * FROM observation WHERE scan_id = ? ORDER BY id", (scan_id,)
    ):
        current = issues.get(obs["fingerprint"])
        if current is None or _SEVERITY_RANK.get(
            obs["severity"], 0
        ) > _SEVERITY_RANK.get(current["severity"], 0):
            issues[obs["fingerprint"]] = obs

    for obs in issues.values():
        conn.execute(
            "INSERT INTO checklist_item (target_id, fingerprint, kind, scope, "
            "resource, title, severity, first_seen_scan_id, last_seen_scan_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(target_id, fingerprint) DO UPDATE SET "
            "title = excluded.title, severity = excluded.severity, "
            "last_seen_scan_id = excluded.last_seen_scan_id",
            (
                target_id,
                obs["fingerprint"],
                obs["kind"],
                _observation_scope(obs),
                obs["resource"],
                obs["title"],
                obs["severity"],
                scan_id,
                scan_id,
            ),
        )


def record_scan(
    user_id: int,
    base_url: str,
    options: dict,
    pages: list[dict],
    status: str,
    *,
    certificate: dict | None = None,
    path: str | None = None,
    skipped_count: int = 0,
    started_at: str | None = None,
) -> int:
    """Store a whole scan at once: start_scan, record_event and finish_scan
    in one call, for callers that already have every page.

    *skipped_count* is how many pages were found but produced no results
    (failed, not HTML, ...). *certificate* is the scan's TLS certificate
    report (ssl_utils), if any.
    """
    scan_id, _ = start_scan(
        user_id, base_url, options, path=path, started_at=started_at
    )
    for page in pages:
        record_event(scan_id, base_url, {"page": page, "type": "page"}, path=path)
    with _connect(path) as conn:
        _store_certificate(conn, scan_id, base_url, certificate)
        conn.execute(
            "UPDATE scan SET skipped_count = ? WHERE id = ?", (skipped_count, scan_id)
        )
    finish_scan(scan_id, status, path=path)
    return scan_id


def get_scan_results(
    scan_id: int, after: int = 0, path: str | None = None
) -> dict | None:
    """A scan and the results it stored, in the order they arrived.

    Only events after sequence number *after* are included, so a client
    following a running scan fetches each page once; "last_seq" is what to
    pass next time. None if there's no such scan.
    """
    expire_stale_scans(path)
    with _connect(path) as conn:
        scan = conn.execute(
            "SELECT s.id, s.target_id, t.base_url, s.started_at, s.finished_at, "
            "s.options, s.status, s.page_count, s.skipped_count, s.results_stored "
            "FROM scan s JOIN target t ON t.id = s.target_id WHERE s.id = ?",
            (scan_id,),
        ).fetchone()
        if scan is None:
            return None
        events = conn.execute(
            "SELECT seq, payload FROM scan_event WHERE scan_id = ? AND seq > ? "
            "ORDER BY seq",
            (scan_id, after),
        ).fetchall()

    pages, skipped, done = [], [], None
    for row in events:
        event = json.loads(zlib.decompress(row["payload"]))
        if event["type"] == "page":
            pages.append(event["page"])
        elif event["type"] == "skipped":
            skipped.append(event)
        elif event["type"] == "done":
            done = event
    return {
        "done": done,
        "last_seq": events[-1]["seq"] if events else after,
        "pages": pages,
        "scan": {
            **dict(scan),
            "options": json.loads(scan["options"]),
            "results_stored": bool(scan["results_stored"]),
        },
        "skipped": skipped,
    }


def list_targets(user_id: int, path: str | None = None) -> list[dict]:
    with _connect(path) as conn:
        rows = conn.execute(
            "SELECT t.id, t.base_url, t.created_at, COUNT(s.id) AS scan_count "
            "FROM target t LEFT JOIN scan s ON s.target_id = t.id "
            "WHERE t.user_id = ? GROUP BY t.id ORDER BY t.created_at DESC",
            (user_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def list_scans(target_id: int, path: str | None = None) -> list[dict]:
    expire_stale_scans(path)
    with _connect(path) as conn:
        rows = conn.execute(
            "SELECT id, started_at, finished_at, options, status, page_count, "
            "skipped_count FROM scan WHERE target_id = ? ORDER BY id DESC",
            (target_id,),
        ).fetchall()
    return [{**dict(r), "options": json.loads(r["options"])} for r in rows]


def list_checklist(
    target_id: int, path: str | None = None, status: str | None = None
) -> list[dict]:
    """List a target's checklist: site-wide items, then scripts, then pages.

    Each item's "pages" are the pages it was seen on in the latest scan that
    saw it (its last_seen_scan_id), and "in_latest_scan" says what the
    target's most recent scan made of it:

    * "found": that scan saw it.
    * "missing": that scan revisited at least one of its pages and didn't see
      it, so it has probably been fixed.
    * "not_checked": that scan didn't revisit any of its pages (page limit,
      failed fetches, a different start URL), so there's no evidence.
    """
    query = (
        "SELECT fingerprint, kind, scope, resource, title, severity, status, notes, "
        "first_seen_scan_id, last_seen_scan_id FROM checklist_item WHERE target_id = ?"
    )
    params: list = [target_id]
    if status:
        query += " AND status = ?"
        params.append(status)
    query += (
        " ORDER BY CASE scope WHEN 'site' THEN 0 WHEN 'script' THEN 1 ELSE 2 END,"
        " resource, kind, title"
    )
    expire_stale_scans(path)
    with _connect(path) as conn:
        rows = conn.execute(query, params).fetchall()
        sightings = conn.execute(
            "SELECT DISTINCT c.fingerprint, o.page_path FROM checklist_item c "
            "JOIN observation o ON o.scan_id = c.last_seen_scan_id "
            "AND o.fingerprint = c.fingerprint "
            "WHERE c.target_id = ? ORDER BY o.page_path",
            (target_id,),
        ).fetchall()
        latest_scan, latest_pages = _latest_scan_pages(conn, target_id)
    pages: dict[str, list[str]] = {}
    for row in sightings:
        pages.setdefault(row["fingerprint"], []).append(row["page_path"])

    def in_latest_scan(row) -> str:
        if row["last_seen_scan_id"] == latest_scan:
            return "found"
        if latest_pages.intersection(pages.get(row["fingerprint"], [])):
            return "missing"
        return "not_checked"

    return [
        {
            **dict(r),
            "in_latest_scan": in_latest_scan(r),
            # _SITE_PATH marks the site as a whole (its certificate), not a page.
            "pages": [p for p in pages.get(r["fingerprint"], []) if p != _SITE_PATH],
        }
        for r in rows
    ]


def _latest_scan_pages(
    conn: sqlite3.Connection, target_id: int
) -> tuple[int | None, set[str]]:
    """The target's most recent finished scan id, and the pages it analysed.

    A running scan doesn't count: its pages so far would make everything it
    hasn't reached yet look fixed. Scans recorded before scan_page existed
    only have the pages that produced findings; those are used as a
    stand-in.
    """
    row = conn.execute(
        "SELECT MAX(id) AS id FROM scan WHERE target_id = ? AND status != 'running'",
        (target_id,),
    ).fetchone()
    if row["id"] is None:
        return None, set()
    paths = conn.execute(
        "SELECT path FROM scan_page WHERE scan_id = :scan "
        "UNION SELECT page_path FROM observation WHERE scan_id = :scan",
        {"scan": row["id"]},
    ).fetchall()
    return row["id"], {p[0] for p in paths}


_EXPORT_MAX_PAGES = 5


def describe_location(item: dict) -> str:
    """Where a checklist item applies, in words, e.g. "/app.js, loaded by 3 pages"."""
    pages = item["pages"]
    count = f"{len(pages)} page{'' if len(pages) == 1 else 's'}"
    if item["resource"] == CERTIFICATE_RESOURCE:
        return "site-wide, TLS certificate"
    if item["scope"] == "site":
        return f"site-wide, seen on {count}"
    if item["scope"] == "script":
        return f"{item['resource']}, loaded by {count}"
    if len(pages) == 1:
        return pages[0]
    shown = ", ".join(pages[:_EXPORT_MAX_PAGES])
    more = len(pages) - _EXPORT_MAX_PAGES
    return f"{count}: {shown}" + (f" and {more} more" if more > 0 else "")


def update_checklist_item(
    target_id: int,
    fingerprint: str,
    notes: str | None = None,
    path: str | None = None,
    status: str | None = None,
) -> bool:
    if status is not None and status not in CHECKLIST_STATUSES:
        raise ValueError(f"status must be one of {', '.join(CHECKLIST_STATUSES)}")

    assignments = []
    params: list = []
    if status is not None:
        assignments.append("status = ?")
        params.append(status)
    if notes is not None:
        assignments.append("notes = ?")
        params.append(notes)
    if not assignments:
        return False

    params.extend([target_id, fingerprint])
    with _connect(path) as conn:
        cur = conn.execute(
            f"UPDATE checklist_item SET {', '.join(assignments)} "
            "WHERE target_id = ? AND fingerprint = ?",
            params,
        )
        updated = cur.rowcount > 0
    return updated


def export_checklist_markdown(target_id: int, path: str | None = None) -> str:
    with _connect(path) as conn:
        target = conn.execute(
            "SELECT base_url FROM target WHERE id = ?", (target_id,)
        ).fetchone()
    if target is None:
        raise KeyError(target_id)

    lines = [f"# Checklist for {target['base_url']}", ""]
    items = list_checklist(target_id, path=path)
    for item in items:
        box = "x" if item["status"] in ("confirmed", "fixed") else " "
        lines.append(
            f"- [{box}] **{item['severity'].upper()}** {item['title']} "
            f"({describe_location(item)}; {item['kind']}) — {item['status']}"
            + (
                " (not found in latest scan)"
                if item["in_latest_scan"] == "missing"
                else ""
            )
        )
        if item["notes"]:
            lines.append(f"  - Notes: {item['notes']}")
    lines.append("")
    return "\n".join(lines)
