"""in_latest_scan: did the most recent scan find, miss, or never recheck an item?"""

import pytest

import accounts
import db

BASE = "https://ctf.example"
OPTIONS = {"max_depth": None, "max_pages": 5, "model": "m", "respect_robots": False}


@pytest.fixture
def user(isolated_db):
    return accounts.create_account("tester", "password123")


def _page(path, *snippets, csp_missing=False):
    return {
        "code_analysis": [],
        "cookie_analysis": [],
        "header_analysis": (
            [
                {
                    "description": "no CSP",
                    "header": "Content-Security-Policy",
                    "present": False,
                    "recommendation": "add CSP",
                    "severity": "high",
                    "value": None,
                }
            ]
            if csp_missing
            else []
        ),
        "path": path,
        "prefilter_candidates": [
            {
                "description": "sink",
                "kind": "dom-sink",
                "line": 1,
                "recommendation": "fix",
                "rule_id": "dom-innerhtml",
                "severity": "high",
                "snippet": snippet,
                "source": "page",
            }
            for snippet in snippets
        ],
    }


def _scan(user, *pages):
    db.record_scan(user, BASE, OPTIONS, list(pages), "complete")
    target_id = db.list_targets(user)[0]["id"]
    return {
        i["title"] if i["kind"] == "header" else i["pages"][0]: i["in_latest_scan"]
        for i in db.list_checklist(target_id)
    }


def test_items_in_the_latest_scan_are_found(user):
    states = _scan(user, _page("/a", "a.innerHTML = x;"))

    assert states == {"/a": "found"}


def test_item_gone_from_a_rechecked_page_is_missing(user):
    _scan(user, _page("/a", "a.innerHTML = x;"))

    # /a was scanned again, cleanly: the finding was fixed.
    states = _scan(user, _page("/a"))

    assert states == {"/a": "missing"}


def test_item_on_a_page_the_latest_scan_skipped_is_not_checked(user):
    _scan(user, _page("/a", "a.innerHTML = x;"), _page("/b", "b.innerHTML = y;"))

    # Latest scan only reached /b (page limit, /a failed to load, ...).
    states = _scan(user, _page("/b", "b.innerHTML = y;"))

    assert states == {"/a": "not_checked", "/b": "found"}


def test_a_clean_page_still_counts_as_rechecked(user):
    # A page with no findings at all leaves no observations; scan_page is
    # what records that it was visited.
    _scan(user, _page("/a", "a.innerHTML = x;"))

    states = _scan(user, _page("/a"), _page("/other"))

    assert states["/a"] == "missing"


def test_site_wide_item_is_missing_once_any_of_its_pages_is_clean(user):
    _scan(user, _page("/", csp_missing=True), _page("/a", csp_missing=True))

    states = _scan(user, _page("/"))

    assert states == {"Content-Security-Policy missing": "missing"}


def test_status_and_notes_are_left_alone(user):
    _scan(user, _page("/a", "a.innerHTML = x;"))
    target_id = db.list_targets(user)[0]["id"]
    (item,) = db.list_checklist(target_id)
    db.update_checklist_item(target_id, item["fingerprint"], status="confirmed")

    _scan(user, _page("/a"))

    (item,) = db.list_checklist(target_id)
    assert item["status"] == "confirmed"
    assert item["in_latest_scan"] == "missing"


def test_markdown_export_marks_missing_items(user):
    _scan(user, _page("/a", "a.innerHTML = x;"))
    _scan(user, _page("/a"))
    target_id = db.list_targets(user)[0]["id"]

    assert "(not found in latest scan)" in db.export_checklist_markdown(target_id)
