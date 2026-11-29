import pytest

from analysis.header_analysis import analyze_headers

_ALL_HEADER_NAMES = {
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
}


def _finding_for(findings, header):
    return next((f for f in findings if f["header"] == header), None)


def test_no_headers_present_flags_all_rules():
    findings = analyze_headers({})
    assert {f["header"] for f in findings} == _ALL_HEADER_NAMES
    assert all(f["present"] is False for f in findings)


def test_fully_configured_headers_produce_no_findings():
    headers = {
        "Content-Security-Policy": "default-src 'self'",
        "Permissions-Policy": "camera=()",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
    }
    assert analyze_headers(headers) == []


def test_header_lookup_is_case_insensitive():
    headers = {"x-content-type-options": "nosniff"}
    findings = analyze_headers(headers)
    assert _finding_for(findings, "X-Content-Type-Options") is None


def test_hsts_missing_max_age_is_high_severity():
    headers = {"Strict-Transport-Security": "includeSubDomains"}
    finding = _finding_for(analyze_headers(headers), "Strict-Transport-Security")
    assert finding["severity"] == "high"


def test_hsts_short_max_age_is_medium_severity():
    headers = {"Strict-Transport-Security": "max-age=3600"}
    finding = _finding_for(analyze_headers(headers), "Strict-Transport-Security")
    assert finding["severity"] == "medium"


def test_xfo_invalid_value_is_flagged():
    headers = {"X-Frame-Options": "ALLOW-FROM https://example.com"}
    finding = _finding_for(analyze_headers(headers), "X-Frame-Options")
    assert finding is not None
    assert finding["severity"] == "medium"


def test_xfo_sameorigin_is_accepted():
    headers = {"X-Frame-Options": "SAMEORIGIN"}
    assert _finding_for(analyze_headers(headers), "X-Frame-Options") is None


def test_xcto_wrong_value_is_flagged():
    headers = {"X-Content-Type-Options": "sniff"}
    finding = _finding_for(analyze_headers(headers), "X-Content-Type-Options")
    assert finding is not None
    assert finding["severity"] == "medium"


class TestCspValues:
    def _csp(self, policy):
        return _finding_for(
            analyze_headers({"Content-Security-Policy": policy}),
            "Content-Security-Policy",
        )

    @pytest.mark.parametrize(
        "policy",
        [
            "default-src 'self'",
            "default-src 'none'; script-src 'self'",
            "script-src 'nonce-abc' 'strict-dynamic'; base-uri 'none'; "
            "object-src 'none'",
            # 'unsafe-inline' is ignored by browsers when a nonce is present.
            "script-src 'nonce-abc' 'unsafe-inline'; base-uri 'self'; "
            "object-src 'none'",
            # With 'strict-dynamic', host and scheme sources are ignored.
            "script-src 'nonce-abc' 'strict-dynamic' https:; base-uri 'none'; "
            "object-src 'none'",
        ],
    )
    def test_strong_policies_pass(self, policy):
        assert self._csp(policy) is None

    @pytest.mark.parametrize(
        "policy,severity,phrase",
        [
            ("default-src 'self' 'unsafe-inline'", "high", "'unsafe-inline'"),
            ("default-src 'self' 'unsafe-eval'", "medium", "'unsafe-eval'"),
            ("default-src 'self'; script-src *", "high", "allows *"),
            ("default-src 'self'; script-src https: data:", "high", "data:, https:"),
            ("default-src 'self'; script-src *.cdn.example", "high", "*.cdn.example"),
            ("img-src 'self'", "medium", "no script-src or default-src"),
            ("default-src 'self'; object-src *", "low", "object-src"),
            (
                "default-src 'self'; script-src 'nonce-abc'",
                "medium",
                "base-uri isn't set",
            ),
        ],
    )
    def test_weak_policies_are_flagged(self, policy, severity, phrase):
        finding = self._csp(policy)

        assert finding["present"] is True
        assert finding["severity"] == severity
        assert phrase in finding["description"]

    def test_several_weaknesses_are_listed_with_the_worst_severity(self):
        finding = self._csp("default-src * 'unsafe-inline' 'unsafe-eval'")

        assert finding["severity"] == "high"
        for phrase in ("'unsafe-inline'", "'unsafe-eval'", "allows *", "object-src"):
            assert phrase in finding["description"]

    def test_a_weakness_cancelled_by_a_second_policy_is_not_flagged(self):
        # Two CSP headers (comma-joined): both are enforced, so the strict
        # one blocks the inline script the lax one would allow.
        finding = self._csp("default-src 'self' 'unsafe-inline', script-src 'self'")

        assert finding is None or "'unsafe-inline'" not in finding["description"]

    def test_report_only_policy_is_called_out(self):
        findings = analyze_headers(
            {"Content-Security-Policy-Report-Only": "default-src 'self'"}
        )
        finding = _finding_for(findings, "Content-Security-Policy")

        assert finding["present"] is False
        assert "Report-Only" in finding["description"]


class TestFrameAncestorsSupersedesXfo:
    def test_missing_xfo_is_fine_when_csp_sets_frame_ancestors(self):
        headers = {
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"
        }

        assert _finding_for(analyze_headers(headers), "X-Frame-Options") is None

    def test_invalid_xfo_is_ignored_when_csp_sets_frame_ancestors(self):
        headers = {
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'",
            "X-Frame-Options": "ALLOW-FROM https://example.com",
        }

        assert _finding_for(analyze_headers(headers), "X-Frame-Options") is None

    def test_missing_xfo_is_still_flagged_without_frame_ancestors(self):
        headers = {"Content-Security-Policy": "default-src 'self'"}

        assert _finding_for(analyze_headers(headers), "X-Frame-Options") is not None


class TestPlainHttp:
    def test_http_page_is_reported_as_not_https_rather_than_missing_hsts(self):
        finding = _finding_for(
            analyze_headers({}, scheme="http"), "Strict-Transport-Security"
        )

        assert finding["severity"] == "high"
        assert "plain HTTP" in finding["description"]
        assert "HTTPS" in finding["recommendation"]

    def test_hsts_sent_over_http_does_not_count(self):
        headers = {"Strict-Transport-Security": "max-age=31536000"}

        finding = _finding_for(
            analyze_headers(headers, scheme="http"), "Strict-Transport-Security"
        )

        assert finding["present"] is True
        assert "browsers ignore it" in finding["description"]

    def test_https_page_with_good_hsts_has_no_finding(self):
        headers = {"Strict-Transport-Security": "max-age=31536000"}

        finding = _finding_for(analyze_headers(headers), "Strict-Transport-Security")
        assert finding is None
