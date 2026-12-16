import ipaddress
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import requests

from crawler import url_utils
from crawler.ssl_utils import get_ssl_certificate
from crawler.url_utils import _is_ssrf_safe, categorize_url, safe_get


def _fake_getaddrinfo(*ips):
    """Build a socket.getaddrinfo-shaped return value for the given IP strings."""

    def fake(hostname, port):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in ips]

    return fake


class TestIsSsrfSafe:
    @pytest.mark.parametrize(
        "ip",
        [
            "127.0.0.1",  # loopback
            "10.0.0.1",  # private
            "192.168.1.1",  # private
            "172.16.0.1",  # private
            "169.254.1.1",  # link-local
            "0.0.0.0",  # reserved
            "224.0.0.1",  # multicast
            "::1",  # loopback (IPv6)
        ],
    )
    def test_blocks_unsafe_addresses(self, monkeypatch, ip):
        monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo(ip))
        assert _is_ssrf_safe("evil.example") is False

    def test_allows_public_address(self, monkeypatch):
        monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo("8.8.8.8"))
        assert _is_ssrf_safe("dns.google") is True

    def test_blocks_if_any_resolved_address_is_unsafe(self, monkeypatch):
        # A hostname resolving to both a public and a private address is unsafe overall
        fake = _fake_getaddrinfo("8.8.8.8", "127.0.0.1")
        monkeypatch.setattr(socket, "getaddrinfo", fake)
        assert _is_ssrf_safe("mixed.example") is False

    def test_unresolvable_hostname_is_unsafe(self, monkeypatch):
        def raise_gaierror(hostname, port):
            raise socket.gaierror("name resolution failed")

        monkeypatch.setattr(socket, "getaddrinfo", raise_gaierror)
        assert _is_ssrf_safe("nonexistent.invalid") is False


class TestCategorizeUrl:
    @pytest.mark.parametrize(
        "href,expected",
        [
            ("", "empty"),
            ("   ", "empty"),
            ("#section", "fragment"),
            ("//example.com/page", "protocol-relative"),
            ("http://example.com/page", "absolute"),
            ("https://example.com/page", "absolute"),
            ("mailto:a@example.com", "special-mailto"),
            ("tel:+15551234567", "special-tel"),
            ("ftp://example.com/file", "special-ftp"),
            ("file:///etc/passwd", "special-file"),
            ("javascript:alert(1)", "special-scheme"),
            ("/page.html", "root-relative"),
            ("?query=1", "query-only"),
            ("page.html", "relative"),
            ("../page.html", "relative"),
        ],
    )
    def test_categorizes(self, href, expected):
        assert categorize_url(href) == expected


class TestIsSsrfSafeSharedAddressSpace:
    def test_blocks_carrier_grade_nat_range(self, monkeypatch):
        monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo("100.64.0.1"))
        assert _is_ssrf_safe("cgnat.example") is False

    def test_blocks_ipv4_mapped_loopback(self, monkeypatch):
        monkeypatch.setattr(
            socket, "getaddrinfo", _fake_getaddrinfo("::ffff:127.0.0.1")
        )
        assert _is_ssrf_safe("mapped.example") is False

    def test_missing_hostname_is_unsafe(self):
        assert _is_ssrf_safe(None) is False


class TestAllowedTargetNetworks:
    @pytest.fixture
    def allow(self, monkeypatch):
        def allow(raw):
            networks = url_utils.parse_networks(raw)
            monkeypatch.setattr(url_utils, "ALLOWED_TARGET_NETWORKS", networks)

        return allow

    def test_nothing_private_is_allowed_by_default(self):
        assert url_utils.parse_networks("") == ()

    @pytest.mark.parametrize("ip", ["127.0.0.1", "127.8.9.10", "::ffff:127.0.0.1"])
    def test_allows_addresses_inside_a_listed_network(self, allow, monkeypatch, ip):
        allow("127.0.0.0/8")
        monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo(ip))
        assert _is_ssrf_safe("local.example") is True

    @pytest.mark.parametrize(
        "ip",
        [
            "10.0.0.1",  # private, not listed
            "169.254.169.254",  # cloud metadata, not listed
            "::1",  # IPv6 loopback isn't in an IPv4 network
        ],
    )
    def test_still_blocks_addresses_outside_them(self, allow, monkeypatch, ip):
        allow("127.0.0.0/8, 10.10.0.0/16")
        monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo(ip))
        assert _is_ssrf_safe("local.example") is False

    def test_a_bare_address_allows_just_that_address(self, allow, monkeypatch):
        allow("192.168.65.254")
        monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo("192.168.65.254"))
        assert _is_ssrf_safe("host.docker.internal") is True
        monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo("192.168.65.1"))
        assert _is_ssrf_safe("host.docker.internal") is False

    def test_every_resolved_address_must_still_be_allowed(self, allow, monkeypatch):
        allow("127.0.0.0/8")
        monkeypatch.setattr(
            socket, "getaddrinfo", _fake_getaddrinfo("127.0.0.1", "10.0.0.1")
        )
        assert _is_ssrf_safe("mixed.example") is False

    def test_a_bad_entry_is_reported_by_name(self):
        with pytest.raises(ValueError, match="'localhost'"):
            url_utils.parse_networks("127.0.0.0/8, localhost")


class _RecordingHandler(BaseHTTPRequestHandler):
    """Serves a few fixed routes and records every request it receives."""

    routes = {
        "/": (200, {}, b"ok"),
        "/to-file": (302, {"Location": "file:///etc/passwd"}, b""),
        "/to-private": (302, {"Location": "http://10.0.0.1/"}, b""),
    }

    def do_GET(self):
        self.server.received.append((self.path, self.headers.get("Host")))
        self.server.secrets.append(
            (self.headers.get("Host"), self.headers.get("X-Secret"))
        )
        port = self.server.server_address[1]
        # Redirects to this same server under another name, or the same one.
        to = {"/to-other": "other.test", "/to-same": "site.test"}.get(self.path)
        if to:
            status, headers, body = 302, {"Location": f"http://{to}:{port}/"}, b""
        else:
            status, headers, body = self.routes.get(self.path, (404, {}, b""))
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def local_server():
    """A real HTTP server on 127.0.0.1, standing in for an internal service."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _RecordingHandler)
    server.received = []
    # (Host, X-Secret header) of each request.
    server.secrets = []
    thread = threading.Thread(daemon=True, target=server.serve_forever)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


_real_getaddrinfo = socket.getaddrinfo


def _scripted_resolver(monkeypatch, answers):
    """Make hostname lookups return *answers* in turn (last one repeats).

    IP literals still resolve normally, since urllib3 resolves the pinned
    address too. Returns the list of hostnames looked up.
    """
    lookups = []

    def fake(host, port, *args, **kwargs):
        try:
            ipaddress.ip_address(host)
        except ValueError:
            lookups.append(host)
            ip = answers[min(len(lookups), len(answers)) - 1]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))]
        return _real_getaddrinfo(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    return lookups


def _allow_loopback_as_public(monkeypatch):
    """Let 127.0.0.1 pass the check, so the local server can play a public site."""
    real = url_utils._is_public_ip
    monkeypatch.setattr(
        url_utils,
        "_is_public_ip",
        lambda ip: ip == ipaddress.ip_address("127.0.0.1") or real(ip),
    )


class TestSafeGetPinning:
    def test_rebinding_between_check_and_connect_is_blocked(
        self, monkeypatch, local_server
    ):
        # The attack: the name is public when the crawl is submitted (the
        # up-front check), then re-pointed at loopback for the real request.
        lookups = _scripted_resolver(monkeypatch, ["93.184.216.34", "127.0.0.1"])
        port = local_server.server_address[1]
        url = f"http://rebind.test:{port}/"

        assert _is_ssrf_safe("rebind.test")
        with pytest.raises(requests.ConnectionError, match="public address"):
            safe_get(url)

        assert local_server.received == []
        assert lookups == ["rebind.test", "rebind.test"]

    def test_connection_goes_to_the_address_that_was_checked(
        self, monkeypatch, local_server
    ):
        # Every lookup after the first says 10.0.0.1. If anything resolved
        # the name again after the check, the request would go there (or be
        # refused); it reaching the local server proves the vetted IP is used.
        _allow_loopback_as_public(monkeypatch)
        lookups = _scripted_resolver(monkeypatch, ["127.0.0.1", "10.0.0.1"])
        port = local_server.server_address[1]

        response = safe_get(f"http://site.test:{port}/")

        assert response.status_code == 200
        assert response.text == "ok"
        assert lookups == ["site.test"]
        # The real hostname is still what's sent in Host.
        assert local_server.received == [("/", f"site.test:{port}")]

    def test_redirect_to_a_private_address_is_blocked(self, monkeypatch, local_server):
        _allow_loopback_as_public(monkeypatch)
        _scripted_resolver(monkeypatch, ["127.0.0.1"])
        port = local_server.server_address[1]

        with pytest.raises(requests.ConnectionError, match="public address"):
            safe_get(f"http://site.test:{port}/to-private")

        assert [path for path, _host in local_server.received] == ["/to-private"]

    def test_redirect_to_disallowed_scheme_is_blocked(self, monkeypatch, local_server):
        _allow_loopback_as_public(monkeypatch)
        _scripted_resolver(monkeypatch, ["127.0.0.1"])
        port = local_server.server_address[1]

        with pytest.raises(requests.exceptions.InvalidURL):
            safe_get(f"http://site.test:{port}/to-file")

    def test_direct_request_to_loopback_is_blocked(self, local_server):
        port = local_server.server_address[1]

        with pytest.raises(requests.ConnectionError):
            safe_get(f"http://127.0.0.1:{port}/")

        assert local_server.received == []

    def test_environment_proxies_are_ignored(self, monkeypatch, local_server):
        # A proxy would receive the connection instead of the target, so the
        # pinned check couldn't vouch for the destination.
        monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid:3128")
        _allow_loopback_as_public(monkeypatch)
        _scripted_resolver(monkeypatch, ["127.0.0.1"])
        port = local_server.server_address[1]

        assert safe_get(f"http://site.test:{port}/").status_code == 200


class TestOriginHeaders:
    """A user's headers for the target (e.g. credentials) mustn't follow a
    redirect to another host, as plain headers do."""

    SECRET = {"X-Secret": "s3cret"}

    def _get(self, monkeypatch, local_server, path):
        _allow_loopback_as_public(monkeypatch)
        _scripted_resolver(monkeypatch, ["127.0.0.1"])
        port = local_server.server_address[1]
        safe_get(
            f"http://site.test:{port}{path}",
            headers={"User-Agent": "scanner"},
            origin_headers=self.SECRET,
        )
        return port

    def test_dropped_when_a_redirect_leaves_the_origin(self, monkeypatch, local_server):
        port = self._get(monkeypatch, local_server, "/to-other")

        assert local_server.secrets == [
            (f"site.test:{port}", "s3cret"),
            (f"other.test:{port}", None),
        ]

    def test_kept_on_a_redirect_within_the_origin(self, monkeypatch, local_server):
        port = self._get(monkeypatch, local_server, "/to-same")

        assert local_server.secrets == [
            (f"site.test:{port}", "s3cret"),
            (f"site.test:{port}", "s3cret"),
        ]

    @pytest.mark.parametrize(
        "url,kept",
        [
            ("https://site.test/b", True),
            ("https://site.test:443/b", True),
            ("http://site.test/b", False),  # downgraded to plain http
            ("https://site.test:8443/b", False),
            ("https://other.test/b", False),
            ("https://sub.site.test/b", False),
        ],
    )
    def test_what_counts_as_the_same_origin(self, url, kept):
        assert url_utils._stays_on_origin("https://site.test/a", url) is kept

    def test_an_http_to_https_upgrade_keeps_them(self):
        assert url_utils._stays_on_origin("http://site.test/", "https://site.test/")
        assert not url_utils._stays_on_origin(
            "http://site.test:8080/", "https://site.test/"
        )

    def test_they_override_plain_headers_of_the_same_name(self):
        merged = url_utils._merge_headers({"User-Agent": "a"}, {"user-agent": "b"})

        assert dict(merged) == {"user-agent": "b"}


_SELF_SIGNED = Path(__file__).parent / "fixtures" / "self_signed.pem"


@pytest.fixture
def self_signed_server():
    """A local HTTPS server with a self-signed certificate for site.test."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _RecordingHandler)
    server.received = []
    server.secrets = []
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(_SELF_SIGNED)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(daemon=True, target=server.serve_forever)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


class TestSelfSignedCertificates:
    def test_a_site_with_a_self_signed_certificate_can_be_fetched(
        self, monkeypatch, self_signed_server
    ):
        # CTF machines usually serve self-signed certificates; verifying
        # them made every HTTPS request (robots.txt first) fail.
        _allow_loopback_as_public(monkeypatch)
        _scripted_resolver(monkeypatch, ["127.0.0.1"])
        port = self_signed_server.server_address[1]

        response = safe_get(f"https://site.test:{port}/")

        assert response.text == "ok"
        assert self_signed_server.received == [("/", f"site.test:{port}")]

    def test_pinning_still_applies_over_https(self, self_signed_server):
        port = self_signed_server.server_address[1]

        with pytest.raises(requests.ConnectionError, match="public address"):
            safe_get(f"https://127.0.0.1:{port}/")

        assert self_signed_server.received == []

    def test_the_certificate_report_still_flags_it(
        self, monkeypatch, self_signed_server
    ):
        _allow_loopback_as_public(monkeypatch)
        _scripted_resolver(monkeypatch, ["127.0.0.1"])
        port = self_signed_server.server_address[1]

        result = get_ssl_certificate("site.test", port=port)

        assert result["error"] == "certificate_verification_failed"
        assert "self-signed" in result["detail"]
        # The bare reason, which the checklist uses to identify the problem.
        assert result["reason"] == "self-signed certificate"


class TestCertificateFetchPinning:
    def test_certificate_is_not_fetched_from_a_private_address(self, monkeypatch):
        _scripted_resolver(monkeypatch, ["10.0.0.1"])
        connected = []
        monkeypatch.setattr(
            socket, "create_connection", lambda *a, **k: connected.append(a)
        )

        result = get_ssl_certificate("internal.test")

        assert result["error"] == "disallowed_address"
        assert connected == []

    def test_certificate_fetch_connects_to_the_vetted_address(self, monkeypatch):
        _scripted_resolver(monkeypatch, ["93.184.216.34", "10.0.0.1"])
        connected = []

        def fake_create_connection(address, timeout=None):
            connected.append(address)
            raise ConnectionRefusedError

        monkeypatch.setattr(socket, "create_connection", fake_create_connection)

        get_ssl_certificate("site.test")

        assert connected == [("93.184.216.34", 443)]
