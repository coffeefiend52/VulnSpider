"""One checklist item per issue, listing the pages it was seen on."""

import sqlite3

import pytest

import accounts
import db

BASE = "https://ctf.example"
OPTIONS = {"max_depth": None, "max_pages": 5, "model": "m", "respect_robots": False}


@pytest.fixture
def user(isolated_db):
    return accounts.create_account("tester", "password123")


def _page(path, candidates=(), cookies=(), headers=(), llm=()):
    return {
        "code_analysis": list(llm),
        "cookie_analysis": list(cookies),
        "header_analysis": list(headers),
        "path": path,
        "prefilter_candidates": list(candidates),
    }


def _missing_csp():
    return {
        "description": "no CSP",
        "header": "Content-Security-Policy",
        "present": False,
        "recommendation": "add CSP",
        "severity": "high",
        "value": None,
    }


def _cookie(name="sid"):
    return {
        "issues": [
            {
                "attribute": "HttpOnly",
                "description": "d",
                "recommendation": "r",
                "severity": "medium",
            }
        ],
        "name": name,
        "raw": f"{name}=abc",
    }


def _candidate(snippet, severity="high", source="page"):
    return {
        "description": "sink",
        "kind": "dom-sink",
        "line": 3,
        "recommendation": "fix",
        "rule_id": "dom-innerhtml",
        "severity": severity,
        "snippet": snippet,
        "source": source,
    }


def _scan(user, pages):
    db.record_scan(user, BASE, OPTIONS, pages, "complete")
    target_id = db.list_targets(user)[0]["id"]
    return target_id, db.list_checklist(target_id)


class TestOneItemPerIssue:
    def test_missing_header_on_every_page_is_one_site_wide_item(self, user):
        pages = [_page(p, headers=[_missing_csp()]) for p in ("/", "/a", "/b")]

        _target, (item,) = _scan(user, pages)

        assert item["scope"] == "site"
        assert item["pages"] == ["/", "/a", "/b"]

    def test_cookie_issue_is_one_item_per_cookie(self, user):
        pages = [
            _page("/", cookies=[_cookie("sid")]),
            _page("/a", cookies=[_cookie("sid"), _cookie("prefs")]),
        ]

        _target, items = _scan(user, pages)

        assert {i["title"]: i["pages"] for i in items} == {
            "Cookie prefs lacks HttpOnly": ["/a"],
            "Cookie sid lacks HttpOnly": ["/", "/a"],
        }

    def test_finding_in_a_shared_script_is_one_item_for_that_script(self, user):
        hit = _candidate("el.innerHTML = x;", source="/static/app.js")
        pages = [_page(p, candidates=[hit]) for p in ("/", "/a")]

        _target, (item,) = _scan(user, pages)

        assert item["scope"] == "script"
        assert item["resource"] == "/static/app.js"
        assert item["pages"] == ["/", "/a"]

    def test_line_repeated_by_a_template_is_one_item(self, user):
        footer = _candidate('<a href="https://x.example" target="_blank">')
        pages = [_page(p, candidates=[footer]) for p in ("/", "/about", "/blog")]

        _target, (item,) = _scan(user, pages)

        assert item["scope"] == "page"
        assert item["pages"] == ["/", "/about", "/blog"]

    def test_different_code_on_different_pages_stays_separate(self, user):
        pages = [
            _page("/a", candidates=[_candidate("a.innerHTML = x;")]),
            _page("/b", candidates=[_candidate("b.innerHTML = y;")]),
        ]

        _target, items = _scan(user, pages)

        assert sorted(i["pages"][0] for i in items) == ["/a", "/b"]

    def test_merged_item_keeps_the_worst_severity(self, user):
        line = "el.innerHTML = x;"
        pages = [
            _page("/a", candidates=[_candidate(line, severity="low")]),
            _page("/b", candidates=[_candidate(line, severity="critical")]),
            _page("/c", candidates=[_candidate(line, severity="medium")]),
        ]

        _target, (item,) = _scan(user, pages)

        assert item["severity"] == "critical"

    def test_site_items_come_first_then_scripts_then_pages(self, user):
        pages = [
            _page(
                "/",
                candidates=[
                    _candidate("p.innerHTML = 1;"),
                    _candidate("s.innerHTML = 2;", source="/app.js"),
                ],
                headers=[_missing_csp()],
            )
        ]

        _target, items = _scan(user, pages)

        assert [i["scope"] for i in items] == ["site", "script", "page"]


class TestPagesTrackTheLatestScan:
    def test_pages_reflect_the_latest_scan_only(self, user):
        _scan(user, [_page(p, headers=[_missing_csp()]) for p in ("/", "/old")])

        _target, (item,) = _scan(user, [_page("/", headers=[_missing_csp()])])

        assert item["pages"] == ["/"]

    def test_status_survives_a_rescan_that_finds_it_on_more_pages(self, user):
        target_id, (item,) = _scan(user, [_page("/", headers=[_missing_csp()])])
        db.update_checklist_item(target_id, item["fingerprint"], status="confirmed")

        _target, (item,) = _scan(
            user, [_page(p, headers=[_missing_csp()]) for p in ("/", "/new")]
        )

        assert item["status"] == "confirmed"
        assert item["pages"] == ["/", "/new"]


class TestDescribeLocation:
    @pytest.mark.parametrize(
        "item,expected",
        [
            (
                {"pages": ["/", "/a"], "resource": "page", "scope": "site"},
                "site-wide, seen on 2 pages",
            ),
            (
                {"pages": ["/"], "resource": "/app.js", "scope": "script"},
                "/app.js, loaded by 1 page",
            ),
            ({"pages": ["/login"], "resource": "page", "scope": "page"}, "/login"),
            (
                {
                    "pages": [f"/p{i}" for i in range(7)],
                    "resource": "page",
                    "scope": "page",
                },
                "7 pages: /p0, /p1, /p2, /p3, /p4 and 2 more",
            ),
        ],
    )
    def test_wording(self, item, expected):
        assert db.describe_location(item) == expected

    def test_markdown_export_uses_it(self, user):
        target_id, _items = _scan(
            user, [_page(p, headers=[_missing_csp()]) for p in ("/", "/a")]
        )

        markdown = db.export_checklist_markdown(target_id)

        assert "(site-wide, seen on 2 pages; header)" in markdown


# The checklist as it was before scope/resource existed: one item per page.
_PER_PAGE_SCHEMA = """
CREATE TABLE target (
    id INTEGER PRIMARY KEY,
    user_id INTEGER,
    base_url TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (user_id, base_url)
);
CREATE TABLE scan (
    id INTEGER PRIMARY KEY,
    target_id INTEGER NOT NULL REFERENCES target(id),
    started_at TEXT NOT NULL,
    finished_at TEXT,
    options TEXT NOT NULL,
    status TEXT NOT NULL
);
CREATE TABLE observation (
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
CREATE TABLE checklist_item (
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
INSERT INTO target VALUES (1, NULL, 'https://old.example', 'x');
INSERT INTO scan VALUES (1, 1, 'a', 'b', '{}', 'complete');
INSERT INTO scan VALUES (2, 1, 'c', 'd', '{}', 'complete');
"""

_CSP = "Content-Security-Policy: missing"
_SINK = "el.innerHTML = x;"
_OLD_ITEMS = [
    # old fingerprint, source, kind, page, resource, snippet, severity,
    # status, notes, scan — one row per old per-page item, plus its sighting
    ("hdr-a", "rule", "header", "/a", "page", _CSP, "high", "open", "", 1),
    ("hdr-b", "rule", "header", "/b", "page", _CSP, "high", "confirmed", "", 2),
    ("js-a", "rule", "dom-sink", "/a", "/app.js", _SINK, "high", "open", "", 1),
    ("js-b", "rule", "dom-sink", "/b", "/app.js", _SINK, "high", "open", "seen", 1),
    ("html-a", "rule", "dom-sink", "/a", "page", "p.innerHTML = y;", "high",
     "open", "", 1),
    # Two runs of the model quoting the same line differently (see #3).
    ("llm-1", "llm", "form", "/", "page", '<input type="password">', "low",
     "fixed", "", 1),
    ("llm-2", "llm", "script:in-element", "/", "page",
     '<input type="password">\n<button>Go</button>', "medium", "open", "", 2),
]  # fmt: skip


def _old_database(tmp_path):
    path = str(tmp_path / "old.sqlite3")
    conn = sqlite3.connect(path)
    conn.executescript(_PER_PAGE_SCHEMA)
    for (
        fingerprint,
        source,
        kind,
        page,
        resource,
        snippet,
        severity,
        status,
        notes,
        scan,
    ) in _OLD_ITEMS:
        conn.execute(
            "INSERT INTO observation (scan_id, fingerprint, source, page_path, "
            "resource, kind, title, snippet, severity, description, "
            "recommendation) VALUES (?, ?, ?, ?, ?, ?, 't', ?, ?, 'd', 'r')",
            (scan, fingerprint, source, page, resource, kind, snippet, severity),
        )
        conn.execute(
            "INSERT INTO checklist_item (target_id, fingerprint, kind, page_path, "
            "title, severity, status, notes, first_seen_scan_id, "
            "last_seen_scan_id) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (fingerprint, kind, page, f"title {fingerprint}", severity, status,
             notes, scan, scan),
        )  # fmt: skip
    conn.commit()
    conn.close()
    return path


def test_per_page_checklist_is_converted_without_losing_anything(tmp_path):
    path = _old_database(tmp_path)

    db.init_db(path)
    db.init_db(path)  # a second start must be a no-op

    items = db.list_checklist(1, path=path)
    by_scope = {}
    for item in items:
        by_scope.setdefault(item["scope"], []).append(item)

    # The CSP item seen on /a and /b becomes one site-wide item, keeping the
    # "confirmed" status that one of them had.
    (site,) = by_scope["site"]
    assert site["status"] == "confirmed"
    assert site["first_seen_scan_id"] == 1
    assert site["last_seen_scan_id"] == 2

    # The bug in /app.js becomes one script item, keeping its notes.
    (script,) = by_scope["script"]
    assert script["resource"] == "/app.js"
    assert script["notes"] == "seen"

    # Page-HTML findings stay, and the two LLM wordings of one issue merge,
    # keeping the worse severity and the more decisive status.
    pages = {i["title"]: i for i in by_scope["page"]}
    assert set(pages) == {"title html-a", "title llm-2"}
    assert pages["title llm-2"]["severity"] == "medium"
    assert pages["title llm-2"]["status"] == "fixed"


def test_converted_items_match_what_a_new_scan_produces(tmp_path):
    path = _old_database(tmp_path)
    db.init_db(path)
    owner = accounts.create_account("owner", "password123", path=path)
    before = {i["fingerprint"]: i for i in db.list_checklist(1, path=path)}

    # Rescanning the same findings must update the converted items, not add
    # new ones alongside them.
    db.record_scan(
        owner,
        "https://old.example",
        OPTIONS,
        [
            _page("/a", candidates=[_candidate(_SINK, source="/app.js")]),
            _page("/a", headers=[_missing_csp()]),
        ],
        "complete",
        path=path,
    )

    after = {i["fingerprint"]: i for i in db.list_checklist(1, path=path)}
    assert set(after) == set(before)
    assert (
        after[next(f for f, i in before.items() if i["scope"] == "site")]["status"]
        == "confirmed"
    )
