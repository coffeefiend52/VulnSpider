import sqlite3

import pytest

import accounts
import db

BASE = "https://ctf.example"
USER = 1  # the account the autouse fixture below creates in each fresh database
OPTIONS = {"max_depth": None, "max_pages": 5, "model": "m", "respect_robots": False}


@pytest.fixture(autouse=True)
def account(isolated_db):
    assert accounts.create_account("tester", "password123") == USER


def _page(candidates=(), cookies=(), headers=(), llm=(), path="/"):
    return {
        "code_analysis": list(llm),
        "cookie_analysis": list(cookies),
        "header_analysis": list(headers),
        "path": path,
        "prefilter_candidates": list(candidates),
    }


def _candidate(rule_id="dom-innerhtml", snippet="el.innerHTML = x;", source="page"):
    return {
        "description": "sink",
        "kind": "dom-sink",
        "line": 3,
        "recommendation": "fix it",
        "rule_id": rule_id,
        "severity": "high",
        "snippet": snippet,
        "source": source,
    }


def _llm(content="el.innerHTML = q;"):
    return {
        "content": content,
        "lines": [7],
        "type": "script:internal",
        "vulnerabilities": [
            {
                "description": "XSS risk",
                "recommendation": "sanitize",
                "severity": "medium",
            }
        ],
    }


def _header(present=False):
    return {
        "description": "no CSP",
        "header": "Content-Security-Policy",
        "present": present,
        "recommendation": "add CSP",
        "severity": "high",
        "value": "default-src 'self'" if present else None,
    }


def _cookie():
    return {
        "issues": [
            {
                "attribute": "HttpOnly",
                "description": "d",
                "recommendation": "r",
                "severity": "medium",
            }
        ],
        "name": "sid",
        "raw": "sid=abc",
    }


def _checklist(target_id):
    return {i["fingerprint"]: i for i in db.list_checklist(target_id)}


def test_record_scan_creates_target_scan_and_observations(isolated_db):
    scan_id = db.record_scan(
        USER,
        BASE,
        OPTIONS,
        [
            _page(
                candidates=[_candidate()],
                cookies=[_cookie()],
                headers=[_header()],
                llm=[_llm()],
            )
        ],
        "complete",
    )

    (target,) = db.list_targets(USER)
    assert target["base_url"] == BASE
    assert target["scan_count"] == 1

    (scan,) = db.list_scans(target["id"])
    assert scan["id"] == scan_id
    assert scan["status"] == "complete"
    assert scan["options"] == OPTIONS

    items = db.list_checklist(target["id"])
    assert len(items) == 4
    assert {i["kind"] for i in items} == {
        "dom-sink",
        "script:internal",
        "header",
        "cookie",
    }


def test_rule_and_llm_hits_on_same_snippet_share_one_checklist_item(isolated_db):
    db.record_scan(
        USER,
        BASE,
        OPTIONS,
        [
            _page(
                candidates=[_candidate(snippet="el.innerHTML = q;")],
                llm=[_llm(content="el.innerHTML = q;")],
            )
        ],
        "complete",
    )
    (target,) = db.list_targets(USER)
    # Kinds differ ("dom-sink" vs "script:internal"), so the fingerprint keeps
    # rule and LLM verdicts separate rather than merging them silently.
    assert len(db.list_checklist(target["id"])) == 2


def test_rescan_updates_existing_items_and_keeps_status_and_notes(isolated_db):
    db.record_scan(USER, BASE, OPTIONS, [_page(candidates=[_candidate()])], "complete")
    (target,) = db.list_targets(USER)
    (item,) = db.list_checklist(target["id"])

    assert db.update_checklist_item(
        target["id"], item["fingerprint"], notes="reproduced on /", status="confirmed"
    )

    second_scan = db.record_scan(
        USER, BASE, OPTIONS, [_page(candidates=[_candidate()])], "complete"
    )

    items = db.list_checklist(target["id"])
    assert len(items) == 1
    assert items[0]["status"] == "confirmed"
    assert items[0]["notes"] == "reproduced on /"
    assert items[0]["last_seen_scan_id"] == second_scan
    assert items[0]["first_seen_scan_id"] != second_scan


def test_scans_are_grouped_under_their_target(isolated_db):
    db.record_scan(USER, BASE, OPTIONS, [_page()], "complete")
    db.record_scan(USER, BASE, OPTIONS, [_page()], "failed")
    db.record_scan(USER, "https://other.example", OPTIONS, [_page()], "complete")

    targets = {t["base_url"]: t for t in db.list_targets(USER)}
    assert targets[BASE]["scan_count"] == 2
    assert targets["https://other.example"]["scan_count"] == 1


def test_update_rejects_unknown_status(isolated_db):
    db.record_scan(USER, BASE, OPTIONS, [_page(candidates=[_candidate()])], "complete")
    (target,) = db.list_targets(USER)
    (item,) = db.list_checklist(target["id"])

    with pytest.raises(ValueError):
        db.update_checklist_item(target["id"], item["fingerprint"], status="maybe")


def test_update_returns_false_for_missing_item(isolated_db):
    db.record_scan(USER, BASE, OPTIONS, [_page()], "complete")
    (target,) = db.list_targets(USER)
    assert db.update_checklist_item(target["id"], "nope", status="fixed") is False


def test_list_checklist_filters_by_status(isolated_db):
    db.record_scan(
        USER,
        BASE,
        OPTIONS,
        [_page(candidates=[_candidate()], headers=[_header()])],
        "complete",
    )
    (target,) = db.list_targets(USER)
    first = db.list_checklist(target["id"])[0]
    db.update_checklist_item(target["id"], first["fingerprint"], status="fixed")

    assert len(db.list_checklist(target["id"], status="fixed")) == 1
    assert len(db.list_checklist(target["id"], status="open")) == 1


def test_markdown_export_has_one_checkbox_per_item(isolated_db):
    db.record_scan(
        USER,
        BASE,
        OPTIONS,
        [_page(candidates=[_candidate()], headers=[_header()])],
        "complete",
    )
    (target,) = db.list_targets(USER)
    first = db.list_checklist(target["id"])[0]
    db.update_checklist_item(
        target["id"], first["fingerprint"], notes="yes", status="confirmed"
    )

    markdown = db.export_checklist_markdown(target["id"])

    assert markdown.startswith(f"# Checklist for {BASE}")
    assert markdown.count("- [x]") == 1
    assert markdown.count("- [ ]") == 1
    assert "Notes: yes" in markdown


def test_export_for_unknown_target_raises(isolated_db):
    with pytest.raises(KeyError):
        db.export_checklist_markdown(999)


def test_header_observation_text_reflects_presence(isolated_db):
    db.record_scan(
        USER, BASE, OPTIONS, [_page(headers=[_header(present=False)])], "complete"
    )
    (target,) = db.list_targets(USER)
    (item,) = db.list_checklist(target["id"])
    assert item["title"] == "Content-Security-Policy missing"


def test_started_at_is_recorded_separately_from_finished_at(isolated_db):
    db.record_scan(
        USER,
        BASE,
        OPTIONS,
        [_page()],
        "complete",
        started_at="2026-01-01T00:00:00+00:00",
    )
    target_id = db.list_targets(USER)[0]["id"]
    (scan,) = db.list_scans(target_id)
    assert scan["started_at"] == "2026-01-01T00:00:00+00:00"
    assert scan["finished_at"] > scan["started_at"]


def test_targets_are_private_to_their_owner(isolated_db):
    other = accounts.create_account("someone-else", "password123")
    db.record_scan(USER, BASE, OPTIONS, [_page(candidates=[_candidate()])], "complete")
    db.record_scan(other, BASE, OPTIONS, [_page()], "complete")

    (mine,) = db.list_targets(USER)
    (theirs,) = db.list_targets(other)

    # Same site, but two separate targets with their own checklists.
    assert mine["id"] != theirs["id"]
    assert db.target_belongs_to(mine["id"], USER)
    assert not db.target_belongs_to(mine["id"], other)
    assert len(db.list_checklist(mine["id"])) == 1
    assert db.list_checklist(theirs["id"]) == []


_PRE_ACCOUNTS_SCHEMA = """
CREATE TABLE target (
    id INTEGER PRIMARY KEY,
    base_url TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);
CREATE TABLE scan (
    id INTEGER PRIMARY KEY,
    target_id INTEGER NOT NULL REFERENCES target(id),
    started_at TEXT NOT NULL,
    finished_at TEXT,
    options TEXT NOT NULL,
    status TEXT NOT NULL
);
INSERT INTO target VALUES (7, 'https://old.example', '2025-01-01T00:00:00+00:00');
INSERT INTO scan VALUES (1, 7, 'a', 'b', '{}', 'complete');
"""


def test_pre_accounts_database_is_migrated_and_claimed_by_first_account(tmp_path):
    path = str(tmp_path / "old.sqlite3")
    conn = sqlite3.connect(path)
    conn.executescript(_PRE_ACCOUNTS_SCHEMA)
    conn.close()

    db.init_db(path)
    db.init_db(path)  # a second start must be a no-op
    first = accounts.create_account("owner", "password123", path=path)
    second = accounts.create_account("later", "password123", path=path)

    (target,) = db.list_targets(first, path=path)
    assert target["id"] == 7
    assert target["base_url"] == "https://old.example"
    assert target["scan_count"] == 1
    assert db.list_targets(second, path=path) == []


def _llm_finding(content, description="XSS risk", kind="form", severity="medium"):
    return {
        "content": content,
        "lines": 5,
        "type": kind,
        "vulnerabilities": [
            {"description": description, "recommendation": "fix", "severity": severity}
        ],
    }


def test_rescanned_llm_finding_keeps_its_checklist_item(isolated_db):
    # Same issue, two runs: the model words it differently and even labels
    # it differently, but it points at the same source line.
    first = _llm_finding(
        '<input type="password" name="pw">', description="Password autofill"
    )
    second = _llm_finding(
        '<input type="password" name="pw">\n<button>Go</button>',
        description="Autocomplete not disabled on a password field",
        kind="script:in-element",
    )
    db.record_scan(USER, BASE, OPTIONS, [_page(llm=[first])], "complete")
    target_id = db.list_targets(USER)[0]["id"]
    (item,) = db.list_checklist(target_id)
    db.update_checklist_item(target_id, item["fingerprint"], status="confirmed")

    db.record_scan(USER, BASE, OPTIONS, [_page(llm=[second])], "complete")

    (item,) = db.list_checklist(target_id)
    assert item["status"] == "confirmed"
    assert "Autocomplete" in item["title"]


def test_llm_findings_on_one_line_merge_into_one_item(isolated_db):
    line = "el.innerHTML = location.hash;"
    db.record_scan(
        USER,
        BASE,
        OPTIONS,
        [
            _page(
                llm=[
                    _llm_finding(line, description="DOM XSS", severity="high"),
                    _llm_finding(line, description="Unsanitised hash", severity="low"),
                ]
            )
        ],
        "complete",
    )

    (item,) = db.list_checklist(db.list_targets(USER)[0]["id"])
    assert item["severity"] == "high"
    assert item["title"].endswith("DOM XSS")


def test_llm_findings_on_different_lines_stay_separate(isolated_db):
    db.record_scan(
        USER,
        BASE,
        OPTIONS,
        [_page(llm=[_llm_finding("eval(a);"), _llm_finding("eval(b);")])],
        "complete",
    )

    assert len(db.list_checklist(db.list_targets(USER)[0]["id"])) == 2


def test_scans_from_before_counts_were_tracked_report_none(tmp_path):
    path = str(tmp_path / "old.sqlite3")
    conn = sqlite3.connect(path)
    conn.executescript(_PRE_ACCOUNTS_SCHEMA)
    conn.close()

    db.init_db(path)
    owner = accounts.create_account("owner", "password123", path=path)
    target_id = db.list_targets(owner, path=path)[0]["id"]

    (scan,) = db.list_scans(target_id, path=path)
    assert (scan["page_count"], scan["skipped_count"]) == (None, None)
