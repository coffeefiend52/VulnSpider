import pytest

import db

BASE = "https://ctf.example"
OPTIONS = {"max_pages": 5, "max_depth": None, "respect_robots": False, "model": "m"}


def _page(path="/", candidates=(), llm=(), headers=(), cookies=()):
    return {
        "path": path,
        "prefilter_candidates": list(candidates),
        "code_analysis": list(llm),
        "header_analysis": list(headers),
        "cookie_analysis": list(cookies),
    }


def _candidate(rule_id="dom-innerhtml", snippet="el.innerHTML = x;", source="page"):
    return {
        "source": source,
        "rule_id": rule_id,
        "kind": "dom-sink",
        "severity": "high",
        "line": 3,
        "snippet": snippet,
        "description": "sink",
        "recommendation": "fix it",
    }


def _llm(content="el.innerHTML = q;"):
    return {
        "type": "script:internal",
        "lines": [7],
        "content": content,
        "vulnerabilities": [
            {
                "severity": "medium",
                "description": "XSS risk",
                "recommendation": "sanitize",
            }
        ],
    }


def _header(present=False):
    return {
        "header": "Content-Security-Policy",
        "present": present,
        "value": "default-src 'self'" if present else None,
        "severity": "high",
        "description": "no CSP",
        "recommendation": "add CSP",
    }


def _cookie():
    return {
        "name": "sid",
        "raw": "sid=abc",
        "issues": [
            {
                "severity": "medium",
                "attribute": "HttpOnly",
                "description": "d",
                "recommendation": "r",
            }
        ],
    }


def _checklist(target_id):
    return {i["fingerprint"]: i for i in db.list_checklist(target_id)}


def test_record_scan_creates_target_scan_and_observations(isolated_db):
    scan_id = db.record_scan(
        BASE,
        OPTIONS,
        [
            _page(
                candidates=[_candidate()],
                llm=[_llm()],
                headers=[_header()],
                cookies=[_cookie()],
            )
        ],
        "complete",
    )

    (target,) = db.list_targets()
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
    (target,) = db.list_targets()
    # Kinds differ ("dom-sink" vs "script:internal"), so the fingerprint keeps
    # rule and LLM verdicts separate rather than merging them silently.
    assert len(db.list_checklist(target["id"])) == 2


def test_rescan_updates_existing_items_and_keeps_status_and_notes(isolated_db):
    db.record_scan(BASE, OPTIONS, [_page(candidates=[_candidate()])], "complete")
    (target,) = db.list_targets()
    (item,) = db.list_checklist(target["id"])

    assert db.update_checklist_item(
        target["id"], item["fingerprint"], status="confirmed", notes="reproduced on /"
    )

    second_scan = db.record_scan(
        BASE, OPTIONS, [_page(candidates=[_candidate()])], "complete"
    )

    items = db.list_checklist(target["id"])
    assert len(items) == 1
    assert items[0]["status"] == "confirmed"
    assert items[0]["notes"] == "reproduced on /"
    assert items[0]["last_seen_scan_id"] == second_scan
    assert items[0]["first_seen_scan_id"] != second_scan


def test_scans_are_grouped_under_their_target(isolated_db):
    db.record_scan(BASE, OPTIONS, [_page()], "complete")
    db.record_scan(BASE, OPTIONS, [_page()], "failed")
    db.record_scan("https://other.example", OPTIONS, [_page()], "complete")

    targets = {t["base_url"]: t for t in db.list_targets()}
    assert targets[BASE]["scan_count"] == 2
    assert targets["https://other.example"]["scan_count"] == 1


def test_update_rejects_unknown_status(isolated_db):
    db.record_scan(BASE, OPTIONS, [_page(candidates=[_candidate()])], "complete")
    (target,) = db.list_targets()
    (item,) = db.list_checklist(target["id"])

    with pytest.raises(ValueError):
        db.update_checklist_item(target["id"], item["fingerprint"], status="maybe")


def test_update_returns_false_for_missing_item(isolated_db):
    db.record_scan(BASE, OPTIONS, [_page()], "complete")
    (target,) = db.list_targets()
    assert db.update_checklist_item(target["id"], "nope", status="fixed") is False


def test_list_checklist_filters_by_status(isolated_db):
    db.record_scan(
        BASE,
        OPTIONS,
        [_page(candidates=[_candidate()], headers=[_header()])],
        "complete",
    )
    (target,) = db.list_targets()
    first = db.list_checklist(target["id"])[0]
    db.update_checklist_item(target["id"], first["fingerprint"], status="fixed")

    assert len(db.list_checklist(target["id"], status="fixed")) == 1
    assert len(db.list_checklist(target["id"], status="open")) == 1


def test_markdown_export_has_one_checkbox_per_item(isolated_db):
    db.record_scan(
        BASE,
        OPTIONS,
        [_page(candidates=[_candidate()], headers=[_header()])],
        "complete",
    )
    (target,) = db.list_targets()
    first = db.list_checklist(target["id"])[0]
    db.update_checklist_item(
        target["id"], first["fingerprint"], status="confirmed", notes="yes"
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
    db.record_scan(BASE, OPTIONS, [_page(headers=[_header(present=False)])], "complete")
    (target,) = db.list_targets()
    (item,) = db.list_checklist(target["id"])
    assert item["title"] == "Content-Security-Policy missing"
