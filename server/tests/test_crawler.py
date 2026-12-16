import threading
from types import SimpleNamespace

import pytest
import requests
from bs4 import BeautifulSoup

from crawler import crawler as crawler_module
from crawler.robots_utils import parse_robots_txt


def _fake_response(text, headers=None, url="https://example.com/"):
    return SimpleNamespace(
        headers=headers or {},
        raise_for_status=lambda: None,
        raw=SimpleNamespace(headers=SimpleNamespace(getlist=lambda name: [])),
        text=text,
        url=url,
    )


def _no_llm(monkeypatch):
    monkeypatch.setattr(
        crawler_module,
        "scan_code_for_vulnerabilities",
        lambda code, **kwargs: {"results": []},
    )


class TestCustomHeadersInRequests:
    def test_page_and_script_requests_send_them_for_the_origin_only(self, monkeypatch):
        _no_llm(monkeypatch)
        calls = []

        def fake_safe_get(url, headers=None, origin_headers=None, timeout=None):
            calls.append((url, headers, origin_headers))
            if url.endswith(".js"):
                return _fake_response("x()", url=url)
            return _fake_response(
                '<script src="/app.js"></script>', {"Content-Type": "text/html"}
            )

        monkeypatch.setattr(crawler_module, "safe_get", fake_safe_get)

        crawler_module.process_page(
            "https://example.com/", headers={"Authorization": "Bearer t"}
        )

        assert calls == [
            (
                "https://example.com/",
                crawler_module.DEFAULT_HEADERS,
                {"Authorization": "Bearer t"},
            ),
            (
                "https://example.com/app.js",
                crawler_module.DEFAULT_HEADERS,
                {"Authorization": "Bearer t"},
            ),
        ]


class TestProcessPageErrorSurfacing:
    def test_html_scan_error_is_recorded_instead_of_dropped(self, monkeypatch):
        monkeypatch.setattr(
            crawler_module, "safe_get", lambda *a, **k: _fake_response("<html></html>")
        )
        monkeypatch.setattr(
            crawler_module,
            "scan_code_for_vulnerabilities",
            lambda code, **kwargs: {
                "error": "boom",
                "results": [],
            },
        )

        page_data, _links = crawler_module.process_page("https://example.com/")

        assert page_data["code_analysis_errors"] == [
            {"message": "boom", "source": "page"}
        ]
        assert page_data["code_analysis"] == []

    def test_clean_scan_has_no_errors(self, monkeypatch):
        monkeypatch.setattr(
            crawler_module, "safe_get", lambda *a, **k: _fake_response("<html></html>")
        )
        _no_llm(monkeypatch)

        page_data, _links = crawler_module.process_page("https://example.com/")

        assert page_data["code_analysis_errors"] == []


class TestFetchLinkedScriptsErrorSurfacing:
    def test_script_scan_error_is_recorded_with_its_source_path(self, monkeypatch):
        soup = BeautifulSoup('<script src="/app.js"></script>', "html.parser")
        monkeypatch.setattr(
            crawler_module, "safe_get", lambda *a, **k: _fake_response("var x = 1;")
        )
        monkeypatch.setattr(
            crawler_module,
            "scan_code_for_vulnerabilities",
            lambda code, **kwargs: {
                "error": "timed out",
                "results": [],
            },
        )

        result = crawler_module.fetch_linked_scripts(soup, "https://example.com/")
        findings, errors = result["findings"], result["errors"]

        assert findings == []
        assert errors == [{"message": "timed out", "source": "/app.js"}]

    def test_clean_script_scan_has_no_errors(self, monkeypatch):
        soup = BeautifulSoup('<script src="/app.js"></script>', "html.parser")
        monkeypatch.setattr(
            crawler_module, "safe_get", lambda *a, **k: _fake_response("var x = 1;")
        )
        _no_llm(monkeypatch)

        result = crawler_module.fetch_linked_scripts(soup, "https://example.com/")
        findings, errors = result["findings"], result["errors"]

        assert findings == []
        assert errors == []


class TestExtractLinks:
    def _links(self, html, page_url="https://example.com/dir/page.html"):
        return crawler_module.extract_links(
            BeautifulSoup(html, "html.parser"), page_url
        )

    def test_relative_links_resolve_against_the_page_not_the_site_root(self):
        assert self._links('<a href="next.html">n</a>') == [
            "https://example.com/dir/next.html"
        ]

    def test_base_href_overrides_the_page_url(self):
        html = '<base href="/other/"><a href="next.html">n</a>'
        assert self._links(html) == ["https://example.com/other/next.html"]

    def test_fragments_are_dropped_and_deduplicated(self):
        html = '<a href="/a#one">1</a><a href="/a#two">2</a><a href="#top">t</a>'
        assert self._links(html) == ["https://example.com/a"]

    def test_off_site_and_non_page_links_are_excluded(self):
        html = (
            '<a href="https://other.example/x">x</a>'
            '<a href="mailto:a@example.com">m</a>'
            '<img src="/logo.png"><iframe src="/framed"></iframe>'
        )
        assert self._links(html) == ["https://example.com/framed"]

    def test_host_comparison_ignores_case(self):
        assert self._links('<a href="https://EXAMPLE.com/x">x</a>') == [
            "https://EXAMPLE.com/x"
        ]


class TestProcessPageScope:
    def test_non_html_response_is_skipped(self, monkeypatch):
        _no_llm(monkeypatch)
        monkeypatch.setattr(
            crawler_module,
            "safe_get",
            lambda *a, **k: _fake_response("PNG", {"Content-Type": "image/png"}),
        )
        with pytest.raises(crawler_module.SkippedPage):
            crawler_module.process_page("https://example.com/logo.png")

    def test_off_site_redirect_is_skipped(self, monkeypatch):
        _no_llm(monkeypatch)
        monkeypatch.setattr(
            crawler_module,
            "safe_get",
            lambda *a, **k: _fake_response("<html></html>", url="https://other.ex/"),
        )
        with pytest.raises(crawler_module.SkippedPage):
            crawler_module.process_page("https://example.com/")

    def test_path_comes_from_the_final_url_after_redirects(self, monkeypatch):
        _no_llm(monkeypatch)
        monkeypatch.setattr(
            crawler_module,
            "safe_get",
            lambda *a, **k: _fake_response(
                "<html></html>",
                {"Content-Type": "text/html; charset=utf-8"},
                url="https://example.com/landing",
            ),
        )
        page_data, _links = crawler_module.process_page("https://example.com/")
        assert page_data["path"] == "/landing"

    def test_findings_say_whether_their_lines_are_the_page_or_a_script(
        self, monkeypatch
    ):
        html = '<html><script src="/app.js"></script></html>'
        monkeypatch.setattr(
            crawler_module,
            "safe_get",
            lambda url, **k: _fake_response(
                "eval(x)" if url.endswith(".js") else html,
                {"Content-Type": "text/html"},
                url=url,
            ),
        )
        monkeypatch.setattr(
            crawler_module,
            "scan_code_for_vulnerabilities",
            lambda code, **kwargs: {
                "results": [
                    {
                        "content": code[:7],
                        "lines": 1,
                        "type": "script:internal",
                        "vulnerabilities": [],
                    }
                ]
            },
        )

        page_data, _links = crawler_module.process_page("https://example.com/")

        assert [f["source"] for f in page_data["code_analysis"]] == [
            "page",
            "/app.js",
        ]


class TestScanCache:
    def test_a_script_shared_by_pages_is_fetched_and_scanned_once(self, monkeypatch):
        calls = []

        def fake_get(url, **kwargs):
            calls.append(url)
            return _fake_response("eval(x)")

        monkeypatch.setattr(crawler_module, "safe_get", fake_get)
        monkeypatch.setattr(
            crawler_module,
            "scan_code_for_vulnerabilities",
            lambda code, **kwargs: {
                "results": [
                    {
                        "content": "eval(x)",
                        "lines": 1,
                        "type": "script:internal",
                        "vulnerabilities": [],
                    }
                ]
            },
        )
        cache = crawler_module.ScanCache()
        soup = BeautifulSoup('<script src="/app.js"></script>', "html.parser")

        first = crawler_module.fetch_linked_scripts(
            soup, "https://example.com/a", scan_cache=cache
        )
        second = crawler_module.fetch_linked_scripts(
            soup, "https://example.com/b", scan_cache=cache
        )

        assert calls == ["https://example.com/app.js"]
        assert first == second
        # Findings are copied per page, so tagging one can't leak into the other.
        assert first["findings"][0] is not second["findings"][0]

    def test_identical_page_html_is_scanned_once(self, monkeypatch):
        scanned = []
        monkeypatch.setattr(
            crawler_module,
            "safe_get",
            lambda url, **k: _fake_response("<html>same shell</html>", url=url),
        )
        monkeypatch.setattr(
            crawler_module,
            "scan_code_for_vulnerabilities",
            lambda code, **kwargs: scanned.append(code) or {"results": []},
        )
        cache = crawler_module.ScanCache()

        for path in ("/a", "/b"):
            crawler_module.process_page(f"https://example.com{path}", scan_cache=cache)

        assert scanned == ["<html>same shell</html>"]

    def test_concurrent_requests_share_one_scan(self):
        cache = crawler_module.ScanCache()
        started = threading.Event()
        release = threading.Event()
        calls = []
        results = []

        def compute():
            calls.append(1)
            started.set()
            release.wait(5)
            return "result"

        def fetch():
            results.append(cache.get("u", compute))

        first = threading.Thread(target=fetch)
        first.start()
        started.wait(5)
        second = threading.Thread(target=fetch)
        second.start()
        release.set()
        first.join(5)
        second.join(5)

        assert calls == [1]
        assert results == ["result", "result"]


class TestCrawlWebsiteStream:
    def _run(self, monkeypatch, site, **kwargs):
        """Crawl a fake *site*, a mapping of url -> the urls that page links to."""
        fetched = []

        def fake_process_page(
            url, headers=None, model=None, scan_cache=None, throttle=None, **kwargs
        ):
            fetched.append(url)
            if url not in site:
                raise requests.ConnectionError("down")
            return {"path": url}, site[url]

        monkeypatch.setattr(crawler_module, "process_page", fake_process_page)
        monkeypatch.setattr(
            crawler_module,
            "fetch_robots_txt",
            lambda base_url, headers=None: {"found": False, "rules": []},
        )
        events = list(
            crawler_module.crawl_website_stream(
                "https://example.com", "https://example.com", **kwargs
            )
        )
        return fetched, events

    def test_start_url_without_slash_is_not_crawled_twice(self, monkeypatch):
        site = {"https://example.com/": ["https://example.com/"]}
        fetched, events = self._run(monkeypatch, site)
        assert fetched == ["https://example.com/"]
        assert [e["type"] for e in events] == ["page", "done"]

    def test_max_pages_counts_successful_pages_only(self, monkeypatch):
        site = {
            "https://example.com/": [
                "https://example.com/broken",
                "https://example.com/a",
                "https://example.com/b",
            ],
            "https://example.com/a": [],
            "https://example.com/b": [],
        }
        _fetched, events = self._run(monkeypatch, site, max_pages=3)
        pages = [e["page"]["path"] for e in events if e["type"] == "page"]
        assert len(pages) == 3
        assert "https://example.com/broken" not in pages

    def test_max_depth_stops_following_links(self, monkeypatch):
        site = {
            "https://example.com/": ["https://example.com/a"],
            "https://example.com/a": ["https://example.com/b"],
            "https://example.com/b": [],
        }
        fetched, _events = self._run(monkeypatch, site, max_depth=1)
        assert sorted(fetched) == ["https://example.com/", "https://example.com/a"]


class TestStoppingACrawl:
    def test_closing_the_stream_cancels_analysis_still_running(self, monkeypatch):
        events_seen = []

        def fake_process_page(url, cancelled=None, **kwargs):
            events_seen.append(cancelled)
            return {"path": url}, ["https://example.com/next"]

        monkeypatch.setattr(crawler_module, "process_page", fake_process_page)
        monkeypatch.setattr(
            crawler_module,
            "fetch_robots_txt",
            lambda base_url, headers=None: {"found": False, "rules": []},
        )
        stream = crawler_module.crawl_website_stream(
            "https://example.com", "https://example.com"
        )

        next(stream)
        (cancelled,) = set(events_seen)
        assert not cancelled.is_set()
        stream.close()

        assert cancelled.is_set()


class TestSkippedPagesAreReported:
    def _crawl(self, monkeypatch, process_page, robots=None, **kwargs):
        monkeypatch.setattr(crawler_module, "process_page", process_page)
        monkeypatch.setattr(
            crawler_module,
            "fetch_robots_txt",
            lambda base_url, headers=None: robots or {"found": False, "rules": []},
        )
        return list(
            crawler_module.crawl_website_stream(
                "https://example.com", "https://example.com", **kwargs
            )
        )

    def test_each_kind_of_skip_is_reported_with_its_reason(self, monkeypatch):
        links = [
            "https://example.com/down",
            "https://example.com/logo.png",
            "https://example.com/away",
            "https://example.com/buggy",
            "https://example.com/private/x",
        ]

        def fake_process_page(
            url, headers=None, model=None, scan_cache=None, throttle=None, **kwargs
        ):
            if url == "https://example.com/":
                return {"path": "/"}, links
            if url.endswith("/down"):
                raise requests.ConnectionError("connection refused")
            if url.endswith("/logo.png"):
                raise crawler_module.SkippedPage("not_html", "Not an HTML page")
            if url.endswith("/away"):
                raise crawler_module.SkippedPage("off_site", "Redirected off-site")
            raise KeyError("bug")

        robots = {
            "found": True,
            "rules": [{"allowed": [], "disallowed": ["/private"], "user_agent": "*"}],
        }
        events = self._crawl(
            monkeypatch, fake_process_page, respect_robots=True, robots=robots
        )

        skipped = {e["path"]: e for e in events if e["type"] == "skipped"}
        assert {path: e["reason"] for path, e in skipped.items()} == {
            "/away": "off_site",
            "/buggy": "error",
            "/down": "fetch_failed",
            "/logo.png": "not_html",
            "/private/x": "robots",
        }
        assert "connection refused" in skipped["/down"]["message"]
        assert skipped["/down"]["url"] == "https://example.com/down"
        # An unexpected error on one page doesn't end the crawl.
        assert events[-1]["type"] == "done"

    def test_done_counts_links_left_unvisited_by_the_page_limit(self, monkeypatch):
        def fake_process_page(
            url, headers=None, model=None, scan_cache=None, throttle=None, **kwargs
        ):
            return {"path": url}, [f"https://example.com/p{i}" for i in range(10)]

        events = self._crawl(monkeypatch, fake_process_page, max_pages=3)

        assert events[-1]["pages_not_visited"] == 8

    def test_done_reports_zero_when_everything_was_visited(self, monkeypatch):
        def fake_process_page(
            url, headers=None, model=None, scan_cache=None, throttle=None, **kwargs
        ):
            return {"path": url}, []

        events = self._crawl(monkeypatch, fake_process_page)

        assert events[-1]["pages_not_visited"] == 0


class TestScriptCoverageIsReported:
    def test_script_that_cannot_be_fetched_is_an_analysis_error(self, monkeypatch):
        def failing_get(*args, **kwargs):
            raise requests.ConnectionError("timed out")

        monkeypatch.setattr(crawler_module, "safe_get", failing_get)
        soup = BeautifulSoup('<script src="/app.js"></script>', "html.parser")

        result = crawler_module.fetch_linked_scripts(soup, "https://example.com/")

        (error,) = result["errors"]
        assert error["source"] == "/app.js"
        assert "Could not fetch script" in error["message"]

    def test_truncated_script_and_page_are_reported(self, monkeypatch):
        truncated = {"analyzed_chars": 10, "total_chars": 99}
        monkeypatch.setattr(
            crawler_module,
            "safe_get",
            lambda url, **k: _fake_response(
                '<script src="/app.js"></script>' if url.endswith("/") else "x"
            ),
        )
        monkeypatch.setattr(
            crawler_module,
            "scan_code_for_vulnerabilities",
            lambda code, **kwargs: {
                "results": [],
                "truncated": truncated,
            },
        )

        page_data, _links = crawler_module.process_page("https://example.com/")

        assert page_data["truncated_sources"] == [
            {**truncated, "source": "page"},
            {**truncated, "source": "/app.js"},
        ]


class TestRequestThrottle:
    def test_requests_are_spaced_by_the_interval(self, monkeypatch):
        clock = [100.0]
        sleeps = []
        monkeypatch.setattr(crawler_module.time, "monotonic", lambda: clock[0])
        monkeypatch.setattr(crawler_module.time, "sleep", sleeps.append)
        throttle = crawler_module.RequestThrottle(2.0)

        for _ in range(3):
            throttle.wait()

        # First goes at once; the others queue up 2s apart.
        assert sleeps == [2.0, 4.0]

    def test_zero_interval_never_waits(self, monkeypatch):
        sleeps = []
        monkeypatch.setattr(crawler_module.time, "sleep", sleeps.append)

        crawler_module.RequestThrottle(0).wait()

        assert sleeps == []


class TestRobotsInTheCrawl:
    def _crawl(self, monkeypatch, robots_raw, respect_robots=True):
        calls = []

        def fake_process_page(
            url, headers=None, model=None, scan_cache=None, throttle=None, **kwargs
        ):
            calls.append((url, throttle))
            links = ["https://example.com/admin/public", "https://example.com/x?sid=1"]
            return {"path": url}, links if url == "https://example.com/" else []

        monkeypatch.setattr(crawler_module, "process_page", fake_process_page)
        monkeypatch.setattr(
            crawler_module,
            "fetch_robots_txt",
            lambda base_url, headers=None: parse_robots_txt(robots_raw),
        )
        events = list(
            crawler_module.crawl_website_stream(
                "https://example.com",
                "https://example.com",
                respect_robots=respect_robots,
            )
        )
        return calls, events

    def test_allow_rules_and_query_strings_are_honoured(self, monkeypatch):
        calls, events = self._crawl(
            monkeypatch,
            "User-agent: *\nDisallow: /admin\nAllow: /admin/public\n"
            "Disallow: /*?sid=\n",
        )

        assert sorted(url for url, _ in calls) == [
            "https://example.com/",
            "https://example.com/admin/public",
        ]
        (skipped,) = [e for e in events if e["type"] == "skipped"]
        assert skipped["url"] == "https://example.com/x?sid=1"

    def test_crawl_delay_throttles_requests_when_respecting_robots(self, monkeypatch):
        calls, _ = self._crawl(monkeypatch, "User-agent: *\nCrawl-delay: 1.5\n")

        (throttle,) = {throttle for _, throttle in calls}  # one per crawl
        assert throttle.interval == 1.5

    def test_huge_crawl_delay_is_capped(self, monkeypatch):
        calls, _ = self._crawl(monkeypatch, "User-agent: *\nCrawl-delay: 3600\n")

        assert calls[0][1].interval == crawler_module._MAX_CRAWL_DELAY

    def test_crawl_delay_is_ignored_when_not_respecting_robots(self, monkeypatch):
        calls, _ = self._crawl(
            monkeypatch, "User-agent: *\nCrawl-delay: 5\n", respect_robots=False
        )

        assert all(throttle is None for _, throttle in calls)


class TestQueryStringPages:
    @pytest.mark.parametrize(
        "url,expected",
        [
            ("https://example.com", "/"),
            ("https://example.com/item", "/item"),
            ("https://example.com/item?id=1", "/item?id=1"),
            ("https://example.com/?q=a&b=2", "/?q=a&b=2"),
        ],
    )
    def test_page_path_keeps_the_query_string(self, url, expected):
        assert crawler_module.page_path(url) == expected

    def test_pages_differing_only_by_query_stay_separate(self, monkeypatch):
        def fake_get(url, **kwargs):
            return _fake_response("<html></html>", url=url)

        monkeypatch.setattr(crawler_module, "safe_get", fake_get)
        _no_llm(monkeypatch)

        paths = [
            crawler_module.process_page(f"https://example.com/item?id={i}")[0]["path"]
            for i in (1, 2)
        ]

        assert paths == ["/item?id=1", "/item?id=2"]


class TestUnreachableRobotsTxt:
    def _crawl(self, monkeypatch, respect_robots):
        fetched = []

        def fake_process_page(
            url, headers=None, model=None, scan_cache=None, throttle=None, **kwargs
        ):
            fetched.append(url)
            return {"path": url}, []

        monkeypatch.setattr(crawler_module, "process_page", fake_process_page)
        monkeypatch.setattr(
            crawler_module,
            "fetch_robots_txt",
            lambda base_url, headers=None: {
                "crawl_delay": None,
                "found": False,
                "rules": [],
                "unreachable": True,
            },
        )
        events = list(
            crawler_module.crawl_website_stream(
                "https://example.com",
                "https://example.com",
                respect_robots=respect_robots,
            )
        )
        return fetched, events

    def test_unreachable_robots_txt_blocks_the_crawl_when_respected(self, monkeypatch):
        fetched, events = self._crawl(monkeypatch, respect_robots=True)

        assert fetched == []
        (skipped,) = [e for e in events if e["type"] == "skipped"]
        assert skipped["reason"] == "robots"
        assert "couldn't be fetched" in skipped["message"]

    def test_unreachable_robots_txt_is_ignored_when_not_respected(self, monkeypatch):
        fetched, _events = self._crawl(monkeypatch, respect_robots=False)

        assert fetched == ["https://example.com/"]
