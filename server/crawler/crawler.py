import base64
import hashlib
import logging
import threading
import time
from collections import deque
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import asdict
from urllib.parse import urldefrag, urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from analysis.code_analysis import OLLAMA_MODEL, scan_code_for_vulnerabilities
from analysis.cookie_analysis import analyze_cookies_from_response
from analysis.header_analysis import analyze_headers
from analysis.prefilter_rules import HTML, JS, run_rules
from crawler.robots_utils import DEFAULT_HEADERS, fetch_robots_txt, is_allowed
from crawler.ssl_utils import get_ssl_certificate
from crawler.url_utils import categorize_url, safe_get

logger = logging.getLogger(__name__)

# Crawl-delay is honoured up to this many seconds; a larger value would stall
# a scan for hours, so it's capped (and the cap is logged).
_MAX_CRAWL_DELAY = 30.0

_LINK_ATTRS = ("href", "routerlink", "routerLink", "ng-href", "data-href", "data-url")
_ROUTER_TO_TAGS = {"router-link", "link", "navlink"}
# Tags whose src is another page worth crawling (img/script/etc. src are not).
_FRAME_TAGS = {"frame", "iframe"}
_CRAWLABLE_URL_TYPES = {"absolute", "protocol-relative", "relative", "root-relative"}
_HTML_CONTENT_TYPES = ("application/xhtml+xml", "text/html")


class SkippedPage(Exception):
    """The URL fetched fine but isn't an in-scope HTML page.

    *reason* is one of SKIP_REASONS, reported to the client with the message.
    """

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason


# Why a page produced no results. Must match schemas.SseSkippedEvent.
SKIP_REASONS = ("error", "fetch_failed", "not_html", "off_site", "robots")


def _iter_link_values(soup, extra_attrs_for=None):
    """Yield every distinct link-like attribute value in *soup*.

    'to' is only read on router-link/link/navlink tags, to avoid false positives.
    *extra_attrs_for* maps tag names to further attributes to read on them.
    """
    seen = set()
    for tag in soup.find_all(True):
        if tag.name == "base":  # sets the resolution base; not a link itself
            continue
        attrs = list(_LINK_ATTRS)
        if tag.name in _ROUTER_TO_TAGS:
            attrs.append("to")
        attrs.extend((extra_attrs_for or {}).get(tag.name, ()))
        for attr in attrs:
            value = tag.get(attr)
            if isinstance(value, str) and value and value not in seen:
                seen.add(value)
                yield value


def _normalize_url(url: str) -> str:
    """Drop the #fragment and give an empty path a "/", so that
    https://x.com, https://x.com/ and https://x.com/#top are one page."""
    url, _ = urldefrag(url)
    parsed = urlparse(url)
    return parsed._replace(path=parsed.path or "/").geturl()


def page_path(url: str) -> str:
    """How a page is identified in results: its path plus any query string.

    The query is kept so /item?id=1 and /item?id=2, which the crawler
    fetches as separate pages, don't merge into one "/item" in the results.
    """
    parsed = urlparse(url)
    return (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")


def _same_host(a: str, b: str) -> bool:
    return urlparse(a).netloc.lower() == urlparse(b).netloc.lower()


class ScanCache:
    """Run each LLM scan at most once per crawl.

    Keyed by script URL for linked scripts: most sites share one bundle
    across every page, and without this each page re-downloaded it and re-ran
    the (slow) LLM scan on identical content. Keyed by a hash of the HTML for
    pages, since many sites (single-page apps especially) serve the same HTML
    at every path. Thread-safe: a page that asks for a scan another worker is
    already running waits for that result instead of starting a second one.
    """

    def __init__(self):
        self._futures: dict[str, Future] = {}
        self._lock = threading.Lock()

    def get(self, url, compute):
        with self._lock:
            future = self._futures.get(url)
            owner = future is None
            if owner:
                future = self._futures[url] = Future()
        if owner:
            try:
                future.set_result(compute())
            except BaseException as e:
                future.set_exception(e)
        return future.result()


class RequestThrottle:
    """Space requests to the target at least *interval* seconds apart.

    Thread-safe: each caller reserves the next free slot, so the gap holds
    across all of a crawl's workers. An interval of 0 never waits.
    """

    def __init__(self, interval: float = 0.0):
        self.interval = interval
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self) -> None:
        if not self.interval:
            return
        with self._lock:
            now = time.monotonic()
            start = max(now, self._next)
            self._next = start + self.interval
        if start > now:
            time.sleep(start - now)


_NO_THROTTLE = RequestThrottle()


def _throttled_get(url, headers, throttle):
    """GET *url*; *headers* are the user's own for the site, sent only on its origin."""
    (throttle or _NO_THROTTLE).wait()
    return safe_get(url, headers=DEFAULT_HEADERS, origin_headers=headers, timeout=10)


def _scan_script(url, headers, model, cancelled=None, throttle=None):
    response = _throttled_get(url, headers, throttle)
    response.raise_for_status()
    scan = scan_code_for_vulnerabilities(
        response.text, cancelled=cancelled, content_type="js", model=model
    )
    return scan, run_rules(response.text, JS)


def fetch_linked_scripts(
    soup,
    page_url,
    cancelled=None,
    headers=None,
    model=OLLAMA_MODEL,
    scan_cache=None,
    throttle=None,
):
    """Fetch and scan same-domain JS files referenced by <script src>.

    Returns a dict of lists, each entry tagged with the script's path:

    * findings: LLM findings
    * errors: one per script that couldn't be fetched, or whose LLM scan
      failed, so callers can surface it instead of treating it as clean
    * candidates: pre-filter rule hits
    * truncated: one per script only partly sent to the LLM
    """
    cache = scan_cache or ScanCache()
    results = []
    errors = []
    candidates = []
    truncated = []

    for tag in soup.find_all("script", src=True):
        full_url = _normalize_url(urljoin(page_url, tag["src"]))

        # Only fetch same-domain scripts, to avoid SSRF against other hosts
        if not _same_host(full_url, page_url):
            continue
        source = urlparse(full_url).path

        try:
            scan, rule_hits = cache.get(
                ("script", full_url),
                lambda u=full_url: _scan_script(
                    u, headers, model, cancelled=cancelled, throttle=throttle
                ),
            )
        except requests.RequestException as e:
            logger.warning("Failed to fetch linked script %s: %s", full_url, e)
            errors.append({"message": f"Could not fetch script: {e}", "source": source})
            continue

        if "error" in scan:
            errors.append({"message": scan["error"], "source": source})
        if "truncated" in scan:
            truncated.append({**scan["truncated"], "source": source})
        # Copy: cached findings are shared across pages and must not be mutated.
        results.extend({**f, "source": source} for f in scan.get("results", []))
        candidates.extend(_candidate_dict(c, source) for c in rule_hits)

    return {
        "candidates": candidates,
        "errors": errors,
        "findings": results,
        "truncated": truncated,
    }


def _candidate_dict(candidate, source):
    return {"source": source, **asdict(candidate)}


def _is_html(response) -> bool:
    content_type = response.headers.get("Content-Type", "")
    # A missing Content-Type is treated as HTML rather than silently skipped.
    return not content_type or content_type.split(";")[0].strip().lower() in (
        _HTML_CONTENT_TYPES
    )


def process_page(
    url,
    cancelled=None,
    headers=None,
    model=OLLAMA_MODEL,
    scan_cache=None,
    throttle=None,
):
    """Fetch and analyse one page.

    Returns (page_data, links): *links* are the same-host URLs found on the
    page, resolved against the page's final URL, for the crawler to follow.
    Raises SkippedPage if the response isn't HTML or redirected off-site, and
    AnalysisCancelled if *cancelled* was set before its analysis started.
    """
    cache = scan_cache or ScanCache()
    response = _throttled_get(url, headers, throttle)
    response.raise_for_status()
    final_url = response.url or url
    if not _same_host(final_url, url):
        raise SkippedPage("off_site", f"Redirected off-site to {final_url}")
    if not _is_html(response):
        content_type = response.headers.get("Content-Type")
        raise SkippedPage("not_html", f"Not an HTML page ({content_type})")

    raw_html = response.text
    # Parse once; reuse soup for link collection and script fetching
    soup = BeautifulSoup(raw_html, "html.parser")

    # Cached results are shared between pages: only copied from below, never
    # changed in place.
    html_scan = cache.get(
        ("page", hashlib.sha256(raw_html.encode("utf-8")).hexdigest()),
        lambda: scan_code_for_vulnerabilities(
            raw_html, cancelled=cancelled, model=model
        ),
    )
    scripts = fetch_linked_scripts(
        soup,
        final_url,
        cancelled=cancelled,
        headers=headers,
        model=model,
        scan_cache=cache,
        throttle=throttle,
    )
    code_analysis_errors = scripts["errors"]
    if "error" in html_scan:
        code_analysis_errors.insert(
            0, {"message": html_scan["error"], "source": "page"}
        )
    truncated_sources = scripts["truncated"]
    if "truncated" in html_scan:
        truncated_sources.insert(0, {**html_scan["truncated"], "source": "page"})

    page_data = {
        # Each finding's "source" says whose lines it refers to: "page" (the
        # HTML) or a script's path, as in code_analysis_errors.
        "code_analysis": [{**f, "source": "page"} for f in html_scan.get("results", [])]
        + scripts["findings"],
        "code_analysis_errors": code_analysis_errors,
        "cookie_analysis": analyze_cookies_from_response(response),
        "header_analysis": analyze_headers(
            dict(response.headers), scheme=urlparse(final_url).scheme
        ),
        "html_content": base64.b64encode(raw_html.encode("utf-8")).decode("utf-8"),
        "links": [
            {
                "link": value,
                "type": (
                    "absolute" if categorize_url(value) == "absolute" else "relative"
                ),
            }
            for value in _iter_link_values(soup)
        ],
        "path": page_path(final_url),
        "prefilter_candidates": [
            _candidate_dict(c, "page") for c in run_rules(raw_html, HTML)
        ]
        + scripts["candidates"],
        "response_headers": [f"{k}: {v}" for k, v in response.headers.items()],
        "truncated_sources": truncated_sources,
    }

    return page_data, extract_links(soup, final_url)


def extract_links(soup, page_url):
    """Return same-host, fragment-free absolute URLs linked from *soup*.

    Relative links are resolved against *page_url* (the page they appear on),
    or against a <base href> if the page declares one.
    """
    base_tag = soup.find("base", href=True)
    resolve_against = urljoin(page_url, base_tag["href"]) if base_tag else page_url

    links = []
    seen = set()
    for href in _iter_link_values(soup, {tag: ("src",) for tag in _FRAME_TAGS}):
        if categorize_url(href) not in _CRAWLABLE_URL_TYPES:
            continue
        full_url = _normalize_url(urljoin(resolve_against, href.strip()))
        if _same_host(full_url, page_url) and full_url not in seen:
            seen.add(full_url)
            links.append(full_url)
    return links


def crawl_website_stream(
    start_url,
    base_url,
    headers=None,
    max_depth=None,
    max_pages=50,
    max_workers=5,
    model=OLLAMA_MODEL,
    respect_robots=False,
):
    """
    Generator that yields SSE event dicts as pages are crawled.

    Yields:
        {"type": "page", "page": <page_data>}   — once per completed page
        {"type": "skipped", "url", "path", "reason", "message"}
            — once per page that produced no results, and why (SKIP_REASONS)
        {"type": "done", "certificate", "robots_txt", "pages_not_visited"}
            — final event; pages_not_visited counts links left in the queue
              when max_pages was reached

    Pages are fetched by a worker pool fed continuously from the frontier, so
    one slow page doesn't hold up the rest. Closing the generator (e.g. the
    client disconnected) cancels any pages not yet started.
    """

    def skipped(url, reason, message):
        return {
            "message": message,
            "path": page_path(url),
            "reason": reason,
            "type": "skipped",
            "url": url,
        }

    parsed_base_url = urlparse(base_url)
    start_url = _normalize_url(start_url)
    queued_urls = {start_url}
    # Frontier holds (url, depth) tuples — depth 0 is the start URL
    frontier = deque([(start_url, 0)])
    pages_done = 0
    scan_cache = ScanCache()
    # Set when the crawl ends, however it ends. Pages still being processed
    # then don't start any more model calls: otherwise a stopped scan's
    # queued pages would keep the model busy, and the next scan waiting.
    cancelled = threading.Event()

    # The user's own headers (e.g. credentials) for the site. Every request
    # adds DEFAULT_HEADERS, and sends these only while it stays on the
    # site's origin (url_utils.safe_get), never to where a redirect leads.
    site_headers = dict(headers or {})

    # Retrieve SSL certificate if HTTPS
    certificate = None
    if parsed_base_url.scheme == "https":
        certificate = get_ssl_certificate(
            parsed_base_url.hostname, port=parsed_base_url.port or 443
        )

    # Fetch and parse robots.txt at crawl start
    robots_txt = fetch_robots_txt(base_url, headers=site_headers)

    robots_unreachable = respect_robots and robots_txt.get("unreachable", False)
    robots_block_message = (
        "robots.txt couldn't be fetched (server error or no response), so the "
        "robots.txt standard treats the whole site as disallowed"
        if robots_unreachable
        else "Disallowed by robots.txt"
    )

    def _is_allowed(url):
        if robots_unreachable:
            return False
        if not (respect_robots and robots_txt["found"]):
            return True
        # Rules can match on the query string too ("Disallow: /*?sessionid=").
        return is_allowed(page_path(url), robots_txt["rules"])

    throttle = None
    requested_delay = robots_txt.get("crawl_delay")
    if respect_robots and requested_delay:
        delay = min(requested_delay, _MAX_CRAWL_DELAY)
        if delay < requested_delay:
            logger.warning("Crawl-delay %ss capped to %ss", requested_delay, delay)
        throttle = RequestThrottle(delay)

    executor = ThreadPoolExecutor(max_workers=max_workers)
    in_flight: dict[Future, tuple[str, int]] = {}
    try:
        while True:
            # Top up the pool. Failed or skipped pages don't count towards
            # max_pages, matching the old behaviour.
            while (
                frontier
                and len(in_flight) < max_workers
                and pages_done + len(in_flight) < max_pages
            ):
                url, depth = frontier.popleft()
                if not _is_allowed(url):
                    logger.info("Skipping %s (%s)", url, robots_block_message)
                    yield skipped(url, "robots", robots_block_message)
                    continue
                future = executor.submit(
                    process_page,
                    url,
                    cancelled=cancelled,
                    headers=site_headers,
                    model=model,
                    scan_cache=scan_cache,
                    throttle=throttle,
                )
                in_flight[future] = (url, depth)
            if not in_flight:
                break

            done, _ = wait(in_flight, return_when=FIRST_COMPLETED)
            for future in done:
                url, depth = in_flight.pop(future)
                try:
                    page_data, links = future.result()
                except requests.RequestException as e:
                    logger.warning("Failed to fetch %s: %s", url, e)
                    yield skipped(url, "fetch_failed", str(e))
                    continue
                except SkippedPage as e:
                    logger.info("Skipping %s: %s", url, e)
                    yield skipped(url, e.reason, str(e))
                    continue
                except Exception as e:
                    # A bug analysing one page shouldn't end the whole crawl.
                    logger.exception("Error processing %s", url)
                    yield skipped(url, "error", f"Error analysing page: {e}")
                    continue

                pages_done += 1
                yield {"page": page_data, "type": "page"}

                if max_depth is None or depth < max_depth:
                    for new_url in links:
                        if new_url not in queued_urls:
                            queued_urls.add(new_url)
                            frontier.append((new_url, depth + 1))
    finally:
        cancelled.set()
        executor.shutdown(cancel_futures=True, wait=False)

    yield {
        "certificate": certificate,
        # Anything still queued was cut off by max_pages (the loop only
        # stops early for that reason).
        "pages_not_visited": len(frontier),
        "robots_txt": robots_txt,
        "type": "done",
    }
