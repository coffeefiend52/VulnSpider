"""A bad TLS certificate becomes a site-wide checklist item."""

import pytest

import accounts
import db
from analysis.certificate_analysis import certificate_findings

BASE = "https://ctf.example"
OPTIONS = {"max_depth": None, "max_pages": 5, "model": "m", "respect_robots": False}

SELF_SIGNED = {
    "detail": "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
    "self-signed certificate (_ssl.c:1018)",
    "error": "certificate_verification_failed",
    "issues": [],
    "reason": "self-signed certificate",
}
VALID = {"expired": False, "expiry_days": 200, "issues": [], "weak_algorithm": False}
TIMED_OUT = {"detail": "timed out", "error": "timeout", "issues": []}


def _page(path):
    return {
        "code_analysis": [],
        "cookie_analysis": [],
        "header_analysis": [],
        "path": path,
        "prefilter_candidates": [],
    }


@pytest.fixture
def user(isolated_db):
    return accounts.create_account("tester", "password123")


def _scan(user, certificate):
    db.record_scan(
        user, BASE, OPTIONS, [_page("/")], "complete", certificate=certificate
    )
    target_id = db.list_targets(user)[0]["id"]
    return db.list_checklist(target_id)


class TestCertificateFindings:
    def test_a_self_signed_certificate_is_untrusted(self):
        (finding,) = certificate_findings(SELF_SIGNED)

        assert (
            finding["title"] == "TLS certificate not trusted (self-signed certificate)"
        )
        assert finding["severity"] == "medium"

    def test_identity_ignores_the_openssl_source_line(self):
        # The same problem reported by a differently built OpenSSL.
        other_build = {
            **SELF_SIGNED,
            "detail": SELF_SIGNED["detail"].replace("1018", "1028"),
        }

        assert certificate_findings(other_build) == certificate_findings(SELF_SIGNED)

    def test_identity_ignores_the_day_count(self):
        soon = certificate_findings({**VALID, "expiry_days": 12})
        sooner = certificate_findings({**VALID, "expiry_days": 11})

        assert [f["key"] for f in soon] == [f["key"] for f in sooner] == ["expiring"]

    def test_a_sound_certificate_has_no_findings(self):
        assert certificate_findings(VALID) == []

    def test_an_unreachable_certificate_has_no_findings(self):
        assert certificate_findings(TIMED_OUT) == []
        assert certificate_findings(None) == []


class TestCertificateChecklistItem:
    def test_is_one_site_wide_item_with_no_pages(self, user):
        (item,) = _scan(user, SELF_SIGNED)

        assert item["scope"] == "site"
        assert item["kind"] == "certificate"
        assert item["pages"] == []
        assert item["in_latest_scan"] == "found"
        assert db.describe_location(item) == "site-wide, TLS certificate"

    def test_rescanning_updates_the_same_item(self, user):
        _scan(user, SELF_SIGNED)
        (item,) = _scan(user, SELF_SIGNED)

        assert item["first_seen_scan_id"] != item["last_seen_scan_id"]

    def test_a_fixed_certificate_shows_as_missing(self, user):
        _scan(user, SELF_SIGNED)

        (item,) = _scan(user, VALID)

        assert item["in_latest_scan"] == "missing"

    def test_a_certificate_that_could_not_be_checked_is_not_rechecked(self, user):
        _scan(user, SELF_SIGNED)

        (item,) = _scan(user, TIMED_OUT)

        assert item["in_latest_scan"] == "not_checked"

    def test_shows_in_the_markdown_export(self, user):
        _scan(user, SELF_SIGNED)
        target_id = db.list_targets(user)[0]["id"]

        markdown = db.export_checklist_markdown(target_id)

        assert "TLS certificate not trusted (self-signed certificate)" in markdown
        assert "site-wide, TLS certificate" in markdown
