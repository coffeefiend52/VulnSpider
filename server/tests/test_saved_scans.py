"""Scans are saved as they run, and can be reopened afterwards."""

import json
import socket
from datetime import UTC, datetime, timedelta

import pytest

import accounts
import app as app_module
import db

BASE = "https://ctf.example"
OPTIONS = {"max_depth": None, "max_pages": 5, "model": "m", "respect_robots": False}

DONE = {
    "certificate": None,
    "pages_not_visited": 0,
    "robots_txt": None,
    "type": "done",
}
SKIPPED = {
    "message": "connection refused",
    "path": "/down",
    "reason": "fetch_failed",
    "type": "skipped",
    "url": f"{BASE}/down",
}


def _sse_events(response):
    return [
        json.loads(line[len("data: ") :])
        for line in response.get_data(as_text=True).splitlines()
        if line.startswith("data: ")
    ]


def _valid_page(path="/"):
    return {
        "code_analysis": [],
        "code_analysis_errors": [],
        "cookie_analysis": [],
        "header_analysis": [],
        "html_content": "",
        "links": [],
        "path": path,
        "prefilter_candidates": [],
        "response_headers": [],
        "truncated_sources": [],
    }


def _page(candidates=(), llm=(), path="/"):
    return {
        **_valid_page(path),
        "code_analysis": list(llm),
        "prefilter_candidates": list(candidates),
    }


def _candidate():
    return {
        "description": "sink",
        "kind": "dom-sink",
        "line": 3,
        "recommendation": "fix it",
        "rule_id": "dom-innerhtml",
        "severity": "high",
        "snippet": "el.innerHTML = x;",
        "source": "page",
    }


def _llm(vulnerabilities=True):
    return {
        "content": "el.innerHTML = q;",
        "lines": [7],
        "source": "page",
        "type": "script:internal",
        "vulnerabilities": (
            [{"description": "XSS", "recommendation": "sanitize", "severity": "medium"}]
            if vulnerabilities
            else []
        ),
    }


def _header():
    return {
        "description": "no CSP",
        "header": "Content-Security-Policy",
        "present": False,
        "recommendation": "add CSP",
        "severity": "high",
        "value": None,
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


def _rule_page(path="/"):
    return _page(candidates=[_candidate()], path=path)


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))
        ],
    )
    app_module.app.config["TESTING"] = True
    test_client = app_module.app.test_client()
    response = test_client.post(
        "/auth/register", json={"password": "password123", "username": "tester"}
    )
    assert response.status_code == 201
    return test_client


def _fake_crawl(monkeypatch, *events):
    def fake_crawl_website_stream(url, base_url, **kwargs):
        yield from events

    monkeypatch.setattr(app_module, "crawl_website_stream", fake_crawl_website_stream)


class TestReopeningAScan:
    def test_a_finished_scan_comes_back_as_it_was_streamed(self, client, monkeypatch):
        page = {"page": _rule_page(), "type": "page"}
        _fake_crawl(monkeypatch, page, SKIPPED, DONE)

        started, streamed_page, _, _ = _sse_events(
            client.post("/crawl", json={"url": f"{BASE}/start"})
        )
        saved = client.get(f"/scans/{started['scan_id']}").get_json()

        assert saved["pages"] == [streamed_page["page"]]
        assert saved["skipped"] == [SKIPPED]
        assert saved["done"] == DONE
        assert saved["scan"]["status"] == "complete"
        assert saved["scan"]["target_id"] == started["target_id"]
        assert saved["scan"]["base_url"] == BASE
        assert saved["scan"]["options"]["url"] == f"{BASE}/start"
        assert saved["scan"]["results_stored"] is True

    def test_after_returns_only_what_came_later(self, client, monkeypatch):
        _fake_crawl(monkeypatch, {"page": _valid_page(), "type": "page"}, DONE)
        (started, *_) = _sse_events(client.post("/crawl", json={"url": BASE}))

        first = client.get(f"/scans/{started['scan_id']}").get_json()
        again = client.get(
            f"/scans/{started['scan_id']}?after={first['last_seq']}"
        ).get_json()

        assert (again["pages"], again["skipped"], again["done"]) == ([], [], None)
        assert again["last_seq"] == first["last_seq"]

    def test_unknown_scan_is_404(self, client):
        assert client.get("/scans/999").status_code == 404

    def test_another_users_scan_is_404(self, client, monkeypatch):
        _fake_crawl(monkeypatch, DONE)
        (started, _) = _sse_events(client.post("/crawl", json={"url": BASE}))

        other = app_module.app.test_client()
        other.post(
            "/auth/register", json={"password": "password123", "username": "other"}
        )

        assert other.get(f"/scans/{started['scan_id']}").status_code == 404


class TestScansAreSavedAsTheyRun:
    def _stream(self, client):
        response = client.post("/crawl", buffered=False, json={"url": BASE})
        return response, iter(response.response)

    def _next_event(self, chunks):
        return json.loads(next(chunks).decode()[len("data: ") :])

    def test_pages_are_saved_before_the_scan_ends(self, client, monkeypatch):
        _fake_crawl(
            monkeypatch,
            {"page": _rule_page(), "type": "page"},
            {"page": _valid_page("/two"), "type": "page"},
            DONE,
        )
        response, chunks = self._stream(client)
        started = self._next_event(chunks)
        self._next_event(chunks)

        midway = client.get(f"/scans/{started['scan_id']}").get_json()
        response.close()

        assert midway["scan"]["status"] == "running"
        assert [p["path"] for p in midway["pages"]] == ["/"]

    def test_a_scan_the_client_leaves_is_stopped_and_keeps_its_findings(
        self, client, monkeypatch
    ):
        _fake_crawl(
            monkeypatch,
            {"page": _rule_page(), "type": "page"},
            {"page": _valid_page("/two"), "type": "page"},
            DONE,
        )
        response, chunks = self._stream(client)
        started = self._next_event(chunks)
        self._next_event(chunks)
        response.close()

        saved = client.get(f"/scans/{started['scan_id']}").get_json()
        items = client.get(f"/targets/{started['target_id']}/checklist").get_json()

        assert saved["scan"]["status"] == "stopped"
        assert [i["kind"] for i in items["items"]] == ["dom-sink"]


class TestFindingsCarryTheirChecklistFingerprint:
    def test_streamed_fingerprints_match_the_checklist(self, client, monkeypatch):
        page = _valid_page()
        page.update(
            code_analysis=[_llm()],
            cookie_analysis=[_cookie()],
            header_analysis=[_header()],
            prefilter_candidates=[_candidate()],
        )
        _fake_crawl(monkeypatch, {"page": page, "type": "page"}, DONE)

        started, streamed, _ = _sse_events(client.post("/crawl", json={"url": BASE}))
        sent = streamed["page"]
        items = client.get(f"/targets/{started['target_id']}/checklist").get_json()

        fingerprints = {
            sent["code_analysis"][0]["fingerprint"],
            sent["cookie_analysis"][0]["issues"][0]["fingerprint"],
            sent["header_analysis"][0]["fingerprint"],
            sent["prefilter_candidates"][0]["fingerprint"],
        }
        assert fingerprints == {i["fingerprint"] for i in items["items"]}

    def test_findings_without_vulnerabilities_have_none(self):
        page = _page(llm=[_llm(vulnerabilities=False)])

        (annotated,) = db.annotate_fingerprints(BASE, page)["code_analysis"]

        assert "fingerprint" not in annotated


class TestInterruptedScans:
    @pytest.fixture
    def user(self):
        return accounts.create_account("dbuser", "password123")

    def _age_heartbeat(self, scan_id):
        old = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
        with db._connect() as conn:
            conn.execute(
                "UPDATE scan SET heartbeat_at = ? WHERE id = ?", (old, scan_id)
            )

    def test_a_silent_scan_becomes_interrupted_and_updates_the_checklist(self, user):
        scan_id, target_id = db.start_scan(user, BASE, OPTIONS)
        db.record_event(
            scan_id, BASE, {"page": _page(candidates=[_candidate()]), "type": "page"}
        )
        self._age_heartbeat(scan_id)

        (scan,) = db.list_scans(target_id)

        assert scan["status"] == "interrupted"
        assert [i["kind"] for i in db.list_checklist(target_id)] == ["dom-sink"]

    def test_a_live_scan_stays_running_and_leaves_the_checklist_alone(self, user):
        scan_id, target_id = db.start_scan(user, BASE, OPTIONS)
        db.record_event(
            scan_id, BASE, {"page": _page(candidates=[_candidate()]), "type": "page"}
        )

        (scan,) = db.list_scans(target_id)

        assert scan["status"] == "running"
        assert db.list_checklist(target_id) == []

    def test_a_running_scan_does_not_make_unvisited_items_look_fixed(self, user):
        db.record_scan(
            user,
            BASE,
            OPTIONS,
            [_page(candidates=[_candidate()], path="/a")],
            "complete",
        )
        target_id = db.list_targets(user)[0]["id"]
        # Has revisited /a without (yet) finding the issue there; if this
        # scan counted as the latest, the item would look fixed.
        scan_id, _ = db.start_scan(user, BASE, OPTIONS)
        db.record_event(scan_id, BASE, {"page": _page(path="/a"), "type": "page"})

        (item,) = db.list_checklist(target_id)

        assert item["in_latest_scan"] == "found"

    def test_finish_rejects_running_as_an_outcome(self, user):
        scan_id, _ = db.start_scan(user, BASE, OPTIONS)

        with pytest.raises(ValueError):
            db.finish_scan(scan_id, "running")
