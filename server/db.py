"""
SQLite persistence for scans and the per-target checklist.

Every finding from every scan is stored as an observation (rule hits and LLM
findings side by side). The checklist is keyed per target by a fingerprint, so
re-scanning the same target updates existing items and keeps any status or
notes you've already recorded.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from datetime import UTC, datetime

DB_PATH = os.environ.get("SCAN_DB_PATH", "scans.sqlite3")

CHECKLIST_STATUSES = ("open", "confirmed", "false_positive", "fixed")

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS target (
    id INTEGER PRIMARY KEY,
    base_url TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan (
    id INTEGER PRIMARY KEY,
    target_id INTEGER NOT NULL REFERENCES target(id),
    started_at TEXT NOT NULL,
    finished_at TEXT,
    options TEXT NOT NULL,
    status TEXT NOT NULL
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

CREATE TABLE IF NOT EXISTS checklist_item (
    target_id INTEGER NOT NULL REFERENCES target(id),
    fingerprint TEXT NOT NULL,
    kind TEXT NOT NULL,
    page_path TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    notes TEXT NOT NULL DEFAULT '',
    first_seen_scan_id INTEGER NOT NULL REFERENCES scan(id),
    last_seen_scan_id INTEGER NOT NULL REFERENCES scan(id),
    PRIMARY KEY (target_id, fingerprint)
);
"""


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _connect(path: str | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(path or DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(path: str | None = None) -> None:
    with _connect(path) as conn:
        conn.executescript(_SCHEMA)
    conn.close()


def _fingerprint(
    base_url: str, page_path: str, resource: str, kind: str, snippet: str
) -> str:
    normalized = " ".join(snippet.split())
    key = "\x1f".join([base_url, page_path, resource, kind, normalized])
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


def _max_severity(severities: list[str]) -> str:
    return max(severities, key=lambda s: _SEVERITY_RANK.get(s, 0), default="info")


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
    ):
        observations.append(
            {
                "fingerprint": _fingerprint(base_url, path, resource, kind, snippet),
                "source": source,
                "page_path": path,
                "resource": resource,
                "kind": kind,
                "title": title,
                "line": line,
                "snippet": snippet,
                "severity": severity,
                "description": description,
                "recommendation": recommendation,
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

    for f in page.get("code_analysis", []):
        vulns = f.get("vulnerabilities", [])
        if not vulns:
            continue
        lines = f.get("lines")
        line = lines[0] if isinstance(lines, list) and lines else lines
        add(
            "llm",
            f.get("source", "page"),
            f["type"],
            f"{f['type']}: {vulns[0]['description'][:80]}",
            line if isinstance(line, int) else None,
            f["content"],
            _max_severity([v["severity"] for v in vulns]),
            "; ".join(v["description"] for v in vulns),
            "; ".join(v["recommendation"] for v in vulns),
        )

    for h in page.get("header_analysis", []):
        state = h["value"] if h["present"] else "missing"
        add(
            "rule",
            "page",
            "header",
            f"{h['header']} {state}",
            None,
            f"{h['header']}: {state}",
            h["severity"],
            h["description"],
            h["recommendation"],
        )

    for cookie in page.get("cookie_analysis", []):
        for issue in cookie["issues"]:
            add(
                "rule",
                "page",
                "cookie",
                f"Cookie {cookie['name']} lacks {issue['attribute']}",
                None,
                f"{cookie['name']} lacks {issue['attribute']}",
                issue["severity"],
                issue["description"],
                issue["recommendation"],
            )

    return observations


def _get_or_create_target(conn: sqlite3.Connection, base_url: str) -> int:
    row = conn.execute(
        "SELECT id FROM target WHERE base_url = ?", (base_url,)
    ).fetchone()
    if row:
        return row["id"]
    cur = conn.execute(
        "INSERT INTO target (base_url, created_at) VALUES (?, ?)", (base_url, _now())
    )
    return cur.lastrowid


def record_scan(
    base_url: str,
    options: dict,
    pages: list[dict],
    status: str,
    path: str | None = None,
) -> int:
    """Store one scan and its observations, and update the target's checklist."""
    with _connect(path) as conn:
        target_id = _get_or_create_target(conn, base_url)
        cur = conn.execute(
            "INSERT INTO scan (target_id, started_at, finished_at, options, status) "
            "VALUES (?, ?, ?, ?, ?)",
            (target_id, _now(), _now(), json.dumps(options), status),
        )
        scan_id = cur.lastrowid

        for page in pages:
            for obs in _observations_from_page(base_url, page):
                conn.execute(
                    "INSERT INTO observation (scan_id, fingerprint, source, page_path, "
                    "resource, kind, title, line, snippet, severity, description, "
                    "recommendation) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
                    ),
                )
                conn.execute(
                    "INSERT INTO checklist_item (target_id, fingerprint, kind, "
                    "page_path, title, severity, first_seen_scan_id, "
                    "last_seen_scan_id) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(target_id, fingerprint) DO UPDATE SET "
                    "title = excluded.title, severity = excluded.severity, "
                    "last_seen_scan_id = excluded.last_seen_scan_id",
                    (
                        target_id,
                        obs["fingerprint"],
                        obs["kind"],
                        obs["page_path"],
                        obs["title"],
                        obs["severity"],
                        scan_id,
                        scan_id,
                    ),
                )
    conn.close()
    return scan_id


def list_targets(path: str | None = None) -> list[dict]:
    with _connect(path) as conn:
        rows = conn.execute(
            "SELECT t.id, t.base_url, t.created_at, COUNT(s.id) AS scan_count "
            "FROM target t LEFT JOIN scan s ON s.target_id = t.id "
            "GROUP BY t.id ORDER BY t.created_at DESC"
        ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def list_scans(target_id: int, path: str | None = None) -> list[dict]:
    with _connect(path) as conn:
        rows = conn.execute(
            "SELECT id, started_at, finished_at, options, status FROM scan "
            "WHERE target_id = ? ORDER BY id DESC",
            (target_id,),
        ).fetchall()
    conn.close()
    return [{**dict(r), "options": json.loads(r["options"])} for r in rows]


def list_checklist(
    target_id: int, status: str | None = None, path: str | None = None
) -> list[dict]:
    query = (
        "SELECT fingerprint, kind, page_path, title, severity, status, notes, "
        "first_seen_scan_id, last_seen_scan_id FROM checklist_item WHERE target_id = ?"
    )
    params: list = [target_id]
    if status:
        query += " AND status = ?"
        params.append(status)
    query += " ORDER BY page_path, kind, title"
    with _connect(path) as conn:
        rows = conn.execute(query, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def update_checklist_item(
    target_id: int,
    fingerprint: str,
    status: str | None = None,
    notes: str | None = None,
    path: str | None = None,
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
    conn.close()
    return updated


def export_checklist_markdown(target_id: int, path: str | None = None) -> str:
    with _connect(path) as conn:
        target = conn.execute(
            "SELECT base_url FROM target WHERE id = ?", (target_id,)
        ).fetchone()
    conn.close()
    if target is None:
        raise KeyError(target_id)

    lines = [f"# Checklist for {target['base_url']}", ""]
    items = list_checklist(target_id, path=path)
    for item in items:
        box = "x" if item["status"] in ("confirmed", "fixed") else " "
        lines.append(
            f"- [{box}] **{item['severity'].upper()}** {item['title']} "
            f"({item['page_path']}, {item['kind']}) — {item['status']}"
        )
        if item["notes"]:
            lines.append(f"  - Notes: {item['notes']}")
    lines.append("")
    return "\n".join(lines)
