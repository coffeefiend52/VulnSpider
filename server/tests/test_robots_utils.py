import pytest
import requests

from crawler import robots_utils
from crawler.robots_utils import USER_AGENT_TOKEN, is_allowed, parse_robots_txt


def _rules(raw):
    return parse_robots_txt(raw)["rules"]


class TestParsing:
    def test_consecutive_user_agents_share_a_group(self):
        rules = _rules("User-agent: a\nUser-agent: b\nDisallow: /x\n")

        assert rules == [
            {"allowed": [], "disallowed": ["/x"], "user_agent": "a"},
            {"allowed": [], "disallowed": ["/x"], "user_agent": "b"},
        ]

    def test_user_agent_after_rules_starts_a_new_group(self):
        rules = _rules("User-agent: a\nDisallow: /a\nUser-agent: b\nDisallow: /b\n")

        assert [(r["user_agent"], r["disallowed"]) for r in rules] == [
            ("a", ["/a"]),
            ("b", ["/b"]),
        ]

    def test_rules_before_any_user_agent_are_ignored(self):
        rules = _rules("Disallow: /orphan\nUser-agent: *\nDisallow: /x\n")

        assert rules == [{"allowed": [], "disallowed": ["/x"], "user_agent": "*"}]

    def test_comments_and_blank_lines_are_ignored(self):
        raw = "# header\nUser-agent: *  # everyone\n\nDisallow: /x # private\n"

        assert _rules(raw) == [{"allowed": [], "disallowed": ["/x"], "user_agent": "*"}]

    def test_sitemaps_are_collected(self):
        raw = "Sitemap: https://x.example/a.xml\nUser-agent: *\nDisallow:\n"

        assert parse_robots_txt(raw)["sitemaps"] == ["https://x.example/a.xml"]


class TestCrawlDelay:
    def test_fractional_delay_is_kept(self):
        assert (
            parse_robots_txt("User-agent: *\nCrawl-delay: 0.5\n")["crawl_delay"] == 0.5
        )

    def test_delay_comes_from_our_own_group_over_the_wildcard(self):
        raw = (
            "User-agent: *\nCrawl-delay: 10\n\n"
            f"User-agent: {USER_AGENT_TOKEN}\nCrawl-delay: 2\n"
        )

        assert parse_robots_txt(raw)["crawl_delay"] == 2

    def test_delay_for_another_crawler_does_not_apply(self):
        raw = "User-agent: Googlebot\nCrawl-delay: 10\n"

        assert parse_robots_txt(raw)["crawl_delay"] is None


class TestMatching:
    @pytest.mark.parametrize(
        "path,expected",
        [
            ("/", True),
            ("/admin", False),
            ("/admin/users", False),
            ("/admin/public", True),  # longer Allow beats shorter Disallow
            ("/admin/public/page", True),
            ("/administrator", False),  # plain prefix match
        ],
    )
    def test_longest_rule_wins(self, path, expected):
        rules = _rules("User-agent: *\nDisallow: /admin\nAllow: /admin/public\n")

        assert is_allowed(path, rules) is expected

    def test_allow_wins_a_tie(self):
        rules = _rules("User-agent: *\nDisallow: /page\nAllow: /page\n")

        assert is_allowed("/page", rules)

    @pytest.mark.parametrize(
        "rule,path,expected",
        [
            ("/*.pdf", "/files/report.pdf", False),
            ("/*.pdf$", "/files/report.pdf", False),
            ("/*.pdf$", "/files/report.pdf?download=1", True),
            ("/*?sessionid=", "/cart?sessionid=abc", False),
            ("/*?sessionid=", "/cart", True),
            ("/private$", "/private", False),
            ("/private$", "/private/x", True),
        ],
    )
    def test_wildcards_and_end_anchor(self, rule, path, expected):
        rules = _rules(f"User-agent: *\nDisallow: {rule}\n")

        assert is_allowed(path, rules) is expected

    def test_our_own_group_replaces_the_wildcard_group(self):
        raw = (
            "User-agent: *\nDisallow: /\n\n"
            f"User-agent: {USER_AGENT_TOKEN}\nDisallow: /secret\n"
        )
        rules = _rules(raw)

        assert is_allowed("/page", rules)
        assert not is_allowed("/secret", rules)

    def test_agent_match_ignores_case(self):
        rules = _rules(f"User-agent: {USER_AGENT_TOKEN.upper()}\nDisallow: /x\n")

        assert not is_allowed("/x", rules)

    def test_groups_for_other_crawlers_do_not_apply(self):
        rules = _rules("User-agent: Googlebot\nDisallow: /\n")

        assert is_allowed("/anything", rules)

    def test_empty_disallow_allows_everything(self):
        assert is_allowed("/x", _rules("User-agent: *\nDisallow:\n"))

    def test_robots_txt_itself_is_always_allowed(self):
        assert is_allowed("/robots.txt", _rules("User-agent: *\nDisallow: /\n"))

    def test_regex_characters_in_rules_are_literal(self):
        rules = _rules("User-agent: *\nDisallow: /a.b(c)\n")

        assert not is_allowed("/a.b(c)", rules)
        assert is_allowed("/aXb(c)", rules)


class TestFetchStatus:
    """RFC 9309 2.3.1: 4xx means no robots.txt; 5xx or no answer, unreachable."""

    def _fetch(self, monkeypatch, outcome):
        def fake_safe_get(url, headers=None, origin_headers=None, timeout=None):
            if isinstance(outcome, Exception):
                raise outcome
            response = requests.Response()
            response.status_code = outcome
            response._content = b"User-agent: *\nDisallow: /private\n"
            response.url = url
            return response

        monkeypatch.setattr(robots_utils, "safe_get", fake_safe_get)
        return robots_utils.fetch_robots_txt("https://example.com")

    def test_found(self, monkeypatch):
        result = self._fetch(monkeypatch, 200)

        assert (result["found"], result["unreachable"]) == (True, False)

    @pytest.mark.parametrize("status", [401, 403, 404, 410])
    def test_client_error_means_no_robots_txt(self, monkeypatch, status):
        result = self._fetch(monkeypatch, status)

        assert (result["found"], result["unreachable"]) == (False, False)

    @pytest.mark.parametrize("status", [500, 502, 503])
    def test_server_error_means_unreachable(self, monkeypatch, status):
        result = self._fetch(monkeypatch, status)

        assert (result["found"], result["unreachable"]) == (False, True)

    @pytest.mark.parametrize(
        "error", [requests.ConnectionError("refused"), requests.Timeout("slow")]
    )
    def test_no_answer_means_unreachable(self, monkeypatch, error):
        result = self._fetch(monkeypatch, error)

        assert (result["found"], result["unreachable"]) == (False, True)
