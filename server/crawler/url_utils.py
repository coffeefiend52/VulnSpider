"""
SSRF-safe HTTP fetching for the crawler.

Every outbound connection is pinned: the hostname is resolved once, at the
moment the socket is opened, every address it resolves to must be allowed, and
the socket is connected to that vetted address. Nothing resolves the name a
second time, so a site can't pass the check with a public address and then
have the actual connection land on 127.0.0.1 or the LAN (DNS rebinding).

Allowed means public, or inside one of the networks listed in the
ALLOWED_TARGET_NETWORKS environment variable (comma-separated CIDRs, empty by
default), for scanning your own local app or a CTF machine on a VPN.
TLS still sends SNI for the real hostname. Certificates aren't verified here,
so sites with self-signed certificates can be scanned; ssl_utils checks and
reports the certificate separately.
"""

import ipaddress
import os
import socket
import warnings
from urllib.parse import urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import InsecureRequestWarning, NewConnectionError

# safe_get deliberately skips certificate verification (see there); without
# this, urllib3 warns on every HTTPS request of every crawl.
warnings.filterwarnings("ignore", category=InsecureRequestWarning)


def _is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    # is_global rejects private, loopback, link-local and reserved ranges,
    # plus shared address space such as 100.64.0.0/10 (carrier-grade NAT,
    # some cloud internals). Multicast can still count as global, so it's
    # rejected separately.
    return ip.is_global and not ip.is_multicast


def parse_networks(
    raw: str,
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """Parse comma-separated CIDRs ("127.0.0.0/8, 10.10.0.0/16"); a bare
    address means just that address. Raises ValueError naming a bad entry."""
    networks = []
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError as e:
            raise ValueError(
                f"ALLOWED_TARGET_NETWORKS: invalid network {entry!r}"
            ) from e
    return tuple(networks)


# Non-public networks the operator has chosen to allow as scan targets. Read
# once, so a typo stops the server starting rather than failing each scan.
ALLOWED_TARGET_NETWORKS = parse_networks(os.environ.get("ALLOWED_TARGET_NETWORKS", ""))


def _is_allowed_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if _is_public_ip(ip):
        return True
    # "::ffff:127.0.0.1" is 127.0.0.1, so it matches IPv4 networks as that.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return any(ip in network for network in ALLOWED_TARGET_NETWORKS)


def resolve_allowed_address(hostname: str | None) -> str | None:
    """Resolve *hostname* and return an address to connect to, or None.

    None if it doesn't resolve, or if *any* address it resolves to isn't
    allowed (see the module docstring): a name that mixes allowed and other
    answers lets the attacker pick which one gets used, so it's refused
    outright.
    """
    if not hostname:
        return None
    try:
        results = socket.getaddrinfo(hostname, None)
    except (socket.gaierror, UnicodeError):
        return None
    addresses = []
    for result in results:
        # Strip any IPv6 zone id ("fe80::1%eth0") before parsing.
        address = result[4][0].split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return None
        if not _is_allowed_ip(ip):
            return None
        addresses.append(address)
    return addresses[0] if addresses else None


def _is_ssrf_safe(hostname: str | None) -> bool:
    """Return False if the hostname resolves to any address that isn't allowed.

    A fast pre-check (used to reject a crawl request up front); the binding
    check is the one made when each connection is opened.
    """
    return resolve_allowed_address(hostname) is not None


class _PinnedConnectionMixin:
    """Resolve and vet the host when the socket is opened, and connect to it.

    urllib3 connects to ``_dns_host`` but uses ``host`` for the Host header,
    TLS SNI and certificate matching, so only the former is swapped for the
    vetted IP, and only for the duration of the connect.
    """

    def _new_conn(self):
        address = resolve_allowed_address(self._dns_host)
        if address is None:
            raise NewConnectionError(
                self,
                f"Connection to {self.host} blocked: it does not resolve "
                "to a public address or an allowed network",
            )
        hostname = self._dns_host
        self._dns_host = address
        try:
            return super()._new_conn()
        finally:
            self._dns_host = hostname


class _PinnedHTTPConnection(_PinnedConnectionMixin, HTTPConnection):
    pass


class _PinnedHTTPSConnection(_PinnedConnectionMixin, HTTPSConnection):
    pass


class _PinnedHTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = _PinnedHTTPConnection


class _PinnedHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = _PinnedHTTPSConnection


class PinnedAdapter(HTTPAdapter):
    """A requests adapter whose every connection goes through the pinning above."""

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {
            "http": _PinnedHTTPConnectionPool,
            "https": _PinnedHTTPSConnectionPool,
        }

    def proxy_manager_for(self, proxy, **proxy_kwargs):
        # A proxy would make the connection to the proxy, not the target, so
        # pinning couldn't vouch for where the request really goes.
        raise requests.exceptions.InvalidURL("Proxies are not supported")


# Shared by all crawls: urllib3's pool manager is thread-safe, and sharing
# it keeps connections to a site alive between requests.
_ADAPTER = PinnedAdapter()


def _new_session() -> requests.Session:
    session = requests.Session()
    # Don't pick up HTTP(S)_PROXY or .netrc from the environment: proxies
    # defeat pinning (see above), and .netrc could send your credentials to
    # whatever site is being scanned.
    session.trust_env = False
    session.mount("http://", _ADAPTER)
    session.mount("https://", _ADAPTER)
    return session


_DEFAULT_PORTS = {"http": 80, "https": 443}


def _merge_headers(headers, overrides):
    """*headers* with *overrides* on top, matching names case-insensitively."""
    merged = requests.structures.CaseInsensitiveDict(headers or {})
    merged.update(overrides or {})
    return merged


def _stays_on_origin(original: str, url: str) -> bool:
    """Whether *url* is on *original*'s origin, so may get its credentials.

    The same host, scheme and port; or, as requests allows for its own auth
    headers, the same host upgraded from http on port 80 to https on 443.
    """
    a, b = urlparse(original), urlparse(url)
    if a.hostname is None or a.hostname != b.hostname:
        return False
    a_port = a.port or _DEFAULT_PORTS.get(a.scheme)
    b_port = b.port or _DEFAULT_PORTS.get(b.scheme)
    if (a.scheme, a_port) == (b.scheme, b_port):
        return True
    return (a.scheme, a_port, b.scheme, b_port) == ("http", 80, "https", 443)


def safe_get(url, headers=None, max_redirects=10, origin_headers=None, timeout=10):
    """
    Drop-in replacement for requests.get() that can only reach public
    addresses (and ALLOWED_TARGET_NETWORKS), on every hop, redirects included.

    Redirects are followed here rather than by requests, so each Location's
    scheme is checked before following it. The address check itself happens
    in PinnedAdapter, when each connection is opened.

    *headers* go with every request. *origin_headers*, e.g. credentials the
    user gave for the site being scanned, go only to *url*'s origin: they're
    dropped for good at the first redirect that leaves it, so a site can't
    redirect them to another host. They win over *headers* of the same name.
    """
    # A fresh session per call, so cookies set by one scanned site (or one
    # user's crawl) never ride along on another's requests.
    session = _new_session()
    start_url = url
    private = dict(origin_headers or {})
    for _ in range(max_redirects + 1):
        scheme = urlparse(url).scheme
        if scheme not in ("http", "https"):
            raise requests.exceptions.InvalidURL(
                f"Request to disallowed scheme blocked: {scheme}"
            )
        if private and not _stays_on_origin(start_url, url):
            private = {}
        response = session.get(
            url,
            allow_redirects=False,
            headers=_merge_headers(headers, private),
            timeout=timeout,
            # Scan targets (CTF machines especially) often use self-signed
            # or expired certificates; refusing them would make the site
            # unscannable. Reading a page isn't trusting it, and the
            # certificate is checked and reported on its own
            # (ssl_utils.get_ssl_certificate). Pinning to a public address
            # doesn't depend on TLS, so it still holds.
            verify=False,
        )
        if not response.is_redirect:
            return response
        url = urljoin(url, response.headers.get("Location", ""))
    raise requests.TooManyRedirects(f"Exceeded {max_redirects} redirects for {url}")


def categorize_url(href):
    """
    Categorize a URL/href into different types:
    - absolute: full URLs with scheme (http://example.com/page)
    - root-relative: URLs starting with / (/page.html)
    - relative: URLs without leading / (page.html, ../page.html)
    - fragment: URLs starting with # (#section)
    - protocol-relative: URLs starting with // (//example.com/page)
    - mailto/tel/etc: Special schemes
    """
    if not href or href.strip() == "":
        return "empty"

    href = href.strip()

    # Fragment/anchor links
    if href.startswith("#"):
        return "fragment"

    # Protocol-relative URLs
    if href.startswith("//"):
        return "protocol-relative"

    # Check if it has a scheme (absolute URL)
    parsed = urlparse(href)
    if parsed.scheme:
        if parsed.scheme in ["http", "https"]:
            return "absolute"
        elif parsed.scheme in ["mailto", "tel", "ftp", "file"]:
            return f"special-{parsed.scheme}"
        else:
            return "special-scheme"

    # Root-relative URLs (start with /)
    if href.startswith("/"):
        return "root-relative"

    # Query-only URLs
    if href.startswith("?"):
        return "query-only"

    # Everything else is relative
    return "relative"
