import ipaddress
import socket
from urllib.parse import urljoin, urlparse

import requests


def _is_ssrf_safe(hostname: str | None) -> bool:
    """Return False if the hostname resolves to any non-public address."""
    if not hostname:
        return False
    try:
        addresses = {r[4][0] for r in socket.getaddrinfo(hostname, None)}
    except (socket.gaierror, UnicodeError):
        return False
    for addr in addresses:
        try:
            # Strip any IPv6 zone id ("fe80::1%eth0") before parsing.
            ip = ipaddress.ip_address(addr.split("%", 1)[0])
        except ValueError:
            return False
        # is_global rejects everything the old private/loopback/link-local/
        # reserved/multicast checks did, plus shared address space such as
        # 100.64.0.0/10 (carrier-grade NAT, some cloud internals).
        if ip.is_multicast or not ip.is_global:
            return False
    return bool(addresses)


def _check_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise requests.exceptions.InvalidURL(
            f"Request to disallowed scheme blocked: {parsed.scheme}"
        )
    if not _is_ssrf_safe(parsed.hostname):
        raise requests.exceptions.ConnectionError(
            f"Request to disallowed address blocked: {url}"
        )


def safe_get(url, headers=None, max_redirects=10, timeout=10):
    """
    Drop-in replacement for requests.get() that validates every hop, the
    first request included, against SSRF rules before sending it.

    Checking the first hop too (not just redirects) means a hostname that
    resolved to a public address when the crawl was submitted, but has since
    been re-pointed at an internal one (DNS rebinding), is refused. A small
    window remains between this check and requests' own resolution; closing
    it fully means connecting to the vetted IP directly.
    """
    for _ in range(max_redirects + 1):
        _check_url(url)
        response = requests.get(
            url, allow_redirects=False, headers=headers, timeout=timeout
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
