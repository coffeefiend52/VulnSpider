import json
import socket

import pytest

import app as app_module


def _sse_events(response):
    body = response.get_data(as_text=True)
    return [
        json.loads(line[len("data: ") :])
        for line in body.splitlines()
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


@pytest.fixture
def client(monkeypatch):
    # Resolve every hostname to a public address so the SSRF check passes by default.
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))
        ],
    )
    app_module.app.config["TESTING"] = True
    test_client = app_module.app.test_client()
    # Registering signs the test client in (it keeps the session cookie).
    response = test_client.post(
        "/auth/register", json={"password": "password123", "username": "tester"}
    )
    assert response.status_code == 201
    return test_client


class TestCrawlEndpoint:
    def test_streams_page_and_done_events(self, client, monkeypatch):
        def fake_crawl_website_stream(url, base_url, **kwargs):
            yield {"page": _valid_page(), "type": "page"}
            yield {
                "certificate": None,
                "pages_not_visited": 0,
                "robots_txt": None,
                "type": "done",
            }

        monkeypatch.setattr(
            app_module, "crawl_website_stream", fake_crawl_website_stream
        )

        response = client.post(
            "/crawl", json={"max_pages": 5, "url": "https://example.com"}
        )

        assert response.status_code == 200
        assert response.mimetype == "text/event-stream"

        events = _sse_events(response)
        assert [e["type"] for e in events] == ["started", "page", "done"]
        assert events[1]["page"]["path"] == "/"

    def test_generator_error_becomes_sse_error_event(self, client, monkeypatch):
        def fake_crawl_website_stream(url, base_url, **kwargs):
            yield {"page": _valid_page(), "type": "page"}
            raise RuntimeError("boom")

        monkeypatch.setattr(
            app_module, "crawl_website_stream", fake_crawl_website_stream
        )

        response = client.post("/crawl", json={"url": "https://example.com"})

        events = _sse_events(response)
        assert events[-1] == {"message": "boom", "type": "error"}

    def test_page_event_that_violates_the_schema_becomes_an_sse_error(
        self, client, monkeypatch
    ):
        def fake_crawl_website_stream(url, base_url, **kwargs):
            # Missing several required Site fields — simulates a page_data dict
            # that has drifted from schemas.Site.
            yield {"page": {"path": "/"}, "type": "page"}

        monkeypatch.setattr(
            app_module, "crawl_website_stream", fake_crawl_website_stream
        )

        response = client.post("/crawl", json={"url": "https://example.com"})

        started, error = _sse_events(response)
        assert started["type"] == "started"
        assert error == {"message": error["message"], "type": "error"}
        assert "html_content" in error["message"]

    def test_rejects_invalid_url(self, client):
        response = client.post("/crawl", json={"url": "not-a-url"})

        assert response.status_code == 400
        assert "url" in response.get_json()["error"]

    def test_rejects_ssrf_unsafe_url(self, client, monkeypatch):
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))
            ],
        )

        response = client.post("/crawl", json={"url": "http://evil.example"})

        assert response.status_code == 400
        assert "url" in response.get_json()["error"]

    def test_rejects_non_http_scheme(self, client):
        response = client.post("/crawl", json={"url": "ftp://example.com"})

        assert response.status_code == 400


class TestChecklistEndpoints:
    def _seed_scan(self, monkeypatch):
        def fake_crawl_website_stream(url, base_url, **kwargs):
            page = _valid_page()
            page["prefilter_candidates"] = [
                {
                    "description": "sink",
                    "kind": "dom-sink",
                    "line": 1,
                    "recommendation": "fix",
                    "rule_id": "dom-innerhtml",
                    "severity": "high",
                    "snippet": "el.innerHTML = x;",
                    "source": "page",
                }
            ]
            yield {"page": page, "type": "page"}
            yield {
                "certificate": None,
                "pages_not_visited": 0,
                "robots_txt": None,
                "type": "done",
            }

        monkeypatch.setattr(
            app_module, "crawl_website_stream", fake_crawl_website_stream
        )

    def test_crawl_persists_the_scan_and_its_checklist(self, client, monkeypatch):
        self._seed_scan(monkeypatch)

        client.post("/crawl", json={"url": "https://ctf.example"}).get_data()

        (target,) = client.get("/targets").get_json()["targets"]
        assert target["base_url"] == "https://ctf.example"
        (scan,) = client.get(f"/targets/{target['id']}/scans").get_json()["scans"]
        assert scan["status"] == "complete"

        items = client.get(f"/targets/{target['id']}/checklist").get_json()["items"]
        assert [i["kind"] for i in items] == ["dom-sink"]

    def test_crawl_records_a_bad_certificate_on_the_checklist(
        self, client, monkeypatch
    ):
        def fake_crawl_website_stream(*args, **kwargs):
            yield {"page": _valid_page(), "type": "page"}
            yield {
                "certificate": {
                    "detail": "certificate verify failed: self-signed certificate",
                    "error": "certificate_verification_failed",
                    "issues": [],
                    "reason": "self-signed certificate",
                },
                "pages_not_visited": 0,
                "robots_txt": None,
                "type": "done",
            }

        monkeypatch.setattr(
            app_module, "crawl_website_stream", fake_crawl_website_stream
        )

        client.post("/crawl", json={"url": "https://ctf.example"}).get_data()

        (target,) = client.get("/targets").get_json()["targets"]
        items = client.get(f"/targets/{target['id']}/checklist").get_json()["items"]
        assert [(i["kind"], i["scope"], i["pages"]) for i in items] == [
            ("certificate", "site", [])
        ]

    def test_patch_updates_status_and_notes(self, client, monkeypatch):
        self._seed_scan(monkeypatch)
        client.post("/crawl", json={"url": "https://ctf.example"}).get_data()
        target_id = client.get("/targets").get_json()["targets"][0]["id"]
        fingerprint = client.get(f"/targets/{target_id}/checklist").get_json()["items"][
            0
        ]["fingerprint"]

        response = client.patch(
            f"/targets/{target_id}/checklist/{fingerprint}",
            json={"notes": "payload fired", "status": "confirmed"},
        )
        assert response.status_code == 200

        (item,) = client.get(
            f"/targets/{target_id}/checklist?status=confirmed"
        ).get_json()["items"]
        assert item["notes"] == "payload fired"

    def test_patch_rejects_invalid_status(self, client, monkeypatch):
        self._seed_scan(monkeypatch)
        client.post("/crawl", json={"url": "https://ctf.example"}).get_data()
        target_id = client.get("/targets").get_json()["targets"][0]["id"]
        fingerprint = client.get(f"/targets/{target_id}/checklist").get_json()["items"][
            0
        ]["fingerprint"]

        response = client.patch(
            f"/targets/{target_id}/checklist/{fingerprint}", json={"status": "maybe"}
        )
        assert response.status_code == 400

    def test_patch_unknown_item_is_404(self, client):
        response = client.patch(
            "/targets/1/checklist/missing", json={"status": "fixed"}
        )
        assert response.status_code == 404

    def test_markdown_export_is_served_as_markdown(self, client, monkeypatch):
        self._seed_scan(monkeypatch)
        client.post("/crawl", json={"url": "https://ctf.example"}).get_data()
        target_id = client.get("/targets").get_json()["targets"][0]["id"]

        response = client.get(f"/targets/{target_id}/checklist.md")

        assert response.status_code == 200
        assert response.mimetype == "text/markdown"
        assert "# Checklist for https://ctf.example" in response.get_data(as_text=True)

    def test_markdown_export_for_unknown_target_is_404(self, client):
        assert client.get("/targets/999/checklist.md").status_code == 404


class TestCrawlRequestValidation:
    @pytest.mark.parametrize(
        "overrides,field",
        [
            ({"max_pages": 0}, "max_pages"),
            ({"max_pages": 201}, "max_pages"),
            ({"max_depth": 0}, "max_depth"),
            ({"max_depth": 21}, "max_depth"),
            ({"model": "   "}, "model"),
            ({"headers": {"X-Test": 1}}, "headers"),
        ],
    )
    def test_out_of_range_values_are_rejected(self, client, overrides, field):
        response = client.post(
            "/crawl", json={"url": "https://example.com", **overrides}
        )

        assert response.status_code == 400
        assert field in response.get_json()["error"]

    @pytest.mark.parametrize(
        "headers,message",
        [
            ({"Bad Name": "x"}, "isn't a valid header name"),
            ({"X:Colon": "x"}, "isn't a valid header name"),
            ({"Host": "internal.example"}, "set by the scanner"),
            ({"transfer-encoding": "chunked"}, "set by the scanner"),
            ({"X-Token": "a", "x-token": "b"}, "more than once"),
            ({"X-Token": "a\r\nX-Injected: 1"}, "line breaks"),
            ({"X-Token": " padded"}, "start or end with a space"),
            ({"X-Token": "x" * 8193}, "longer than"),
            ({f"X-{i}": "v" for i in range(21)}, "At most 20"),
        ],
    )
    def test_unsendable_custom_headers_are_rejected(self, client, headers, message):
        response = client.post(
            "/crawl", json={"headers": headers, "url": "https://example.com"}
        )

        assert response.status_code == 400
        (error,) = response.get_json()["error"]["headers"]
        assert message in error

    def test_non_json_body_is_a_400_not_a_415(self, client):
        response = client.post("/crawl", content_type="text/plain", data="url=x")

        assert response.status_code == 400


class TestCustomHeaders:
    def test_headers_reach_the_crawl_but_only_their_names_are_saved(
        self, client, monkeypatch
    ):
        passed = []

        def fake_crawl_website_stream(url, base_url, **kwargs):
            passed.append(kwargs["headers"])
            yield {
                "certificate": None,
                "pages_not_visited": 0,
                "robots_txt": None,
                "type": "done",
            }

        monkeypatch.setattr(
            app_module, "crawl_website_stream", fake_crawl_website_stream
        )
        headers = {"Authorization": "Bearer s3cret", "X-Tenant": "blue"}

        client.post(
            "/crawl", json={"headers": headers, "url": "https://ctf.example"}
        ).get_data()

        assert passed == [headers]
        target_id = client.get("/targets").get_json()["targets"][0]["id"]
        (scan,) = client.get(f"/targets/{target_id}/scans").get_json()["scans"]
        assert scan["options"]["header_names"] == ["Authorization", "X-Tenant"]
        assert "s3cret" not in json.dumps(scan)


class TestChecklistPatchValidation:
    def test_non_string_notes_are_rejected(self, client, monkeypatch):
        TestChecklistEndpoints()._seed_scan(monkeypatch)
        client.post("/crawl", json={"url": "https://ctf.example"}).get_data()
        target_id = client.get("/targets").get_json()["targets"][0]["id"]

        response = client.patch(
            f"/targets/{target_id}/checklist/abc", json={"notes": {"a": 1}}
        )

        assert response.status_code == 400
        assert "notes" in response.get_json()["error"]


class TestSkippedPagesInTheStream:
    def test_skipped_events_are_streamed_and_counted_on_the_scan(
        self, client, monkeypatch
    ):
        def fake_crawl_website_stream(url, base_url, **kwargs):
            yield {"page": _valid_page(), "type": "page"}
            yield {
                "message": "connection refused",
                "path": "/down",
                "reason": "fetch_failed",
                "type": "skipped",
                "url": "https://example.com/down",
            }
            yield {
                "certificate": None,
                "pages_not_visited": 4,
                "robots_txt": None,
                "type": "done",
            }

        monkeypatch.setattr(
            app_module, "crawl_website_stream", fake_crawl_website_stream
        )

        events = _sse_events(client.post("/crawl", json={"url": "https://ex.com"}))

        assert [e["type"] for e in events] == ["started", "page", "skipped", "done"]
        assert events[2]["reason"] == "fetch_failed"
        assert events[3]["pages_not_visited"] == 4
        target_id = client.get("/targets").get_json()["targets"][0]["id"]
        (scan,) = client.get(f"/targets/{target_id}/scans").get_json()["scans"]
        assert (scan["page_count"], scan["skipped_count"]) == (1, 1)


class TestModelValidation:
    def _stream_model(self, client, monkeypatch, model):
        """Start a crawl with *model*; return (response, model the crawl got)."""
        used = []

        def fake_crawl_website_stream(url, base_url, **kwargs):
            used.append(kwargs["model"])
            yield {
                "certificate": None,
                "pages_not_visited": 0,
                "robots_txt": None,
                "type": "done",
            }

        monkeypatch.setattr(
            app_module, "crawl_website_stream", fake_crawl_website_stream
        )
        response = client.post(
            "/crawl", json={"model": model, "url": "https://example.com"}
        )
        response.get_data()
        return response, used

    def test_installed_model_is_used(self, client, monkeypatch):
        monkeypatch.setattr(
            app_module, "_installed_models", lambda: ["llama3:8b", "qwen:latest"]
        )

        response, used = self._stream_model(client, monkeypatch, "llama3:8b")

        assert response.status_code == 200
        assert used == ["llama3:8b"]

    def test_untagged_name_means_latest(self, client, monkeypatch):
        monkeypatch.setattr(app_module, "_installed_models", lambda: ["qwen:latest"])

        response, used = self._stream_model(client, monkeypatch, "qwen")

        assert response.status_code == 200
        assert used == ["qwen:latest"]

    def test_unknown_model_is_rejected_before_crawling(self, client, monkeypatch):
        monkeypatch.setattr(app_module, "_installed_models", lambda: ["llama3:8b"])

        response, used = self._stream_model(client, monkeypatch, "gpt-4")

        assert response.status_code == 400
        (message,) = response.get_json()["error"]["model"]
        assert "gpt-4" in message
        assert "llama3:8b" in message
        assert used == []

    def test_unreachable_ollama_is_a_502_not_a_failed_crawl(self, client, monkeypatch):
        def unreachable():
            raise app_module.http_client.ConnectionError("refused")

        monkeypatch.setattr(app_module, "_installed_models", unreachable)

        response, used = self._stream_model(client, monkeypatch, "anything")

        assert response.status_code == 502
        assert "Ollama" in response.get_json()["error"]
        assert used == []


class TestModelsEndpoint:
    def test_lists_installed_models_and_the_default(self, client, monkeypatch):
        monkeypatch.setattr(app_module, "_installed_models", lambda: ["a:1", "b:2"])

        response = client.get("/models")

        assert response.status_code == 200
        assert response.get_json() == {
            "default": app_module.OLLAMA_MODEL,
            "models": ["a:1", "b:2"],
        }
