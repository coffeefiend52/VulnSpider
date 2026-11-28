import base64
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from analysis.code_analysis import OLLAMA_MODEL, scan_code_for_vulnerabilities
from analysis.cookie_analysis import analyze_cookies_from_response
from analysis.header_analysis import analyze_headers
from analysis.prefilter_rules import HTML, JS, run_rules
from crawler.robots_utils import fetch_robots_txt, is_disallowed
from crawler.ssl_utils import get_ssl_certificate
from crawler.url_utils import categorize_url, safe_get

logger = logging.getLogger(__name__)

_DEFAULT_HEADERS = {
    "User-Agent": "ai-web-crawler-security/1.0 (security scanner)",
}

_LINK_ATTRS = ["href", "routerlink", "routerLink", "ng-href", "data-href", "data-url"]
_ROUTER_TO_TAGS = {"router-link", "link", "navlink"}


def fetch_linked_scripts(soup, page_url, headers=None, model=OLLAMA_MODEL):
    """Fetch and scan same-domain JS files referenced by <script src>.

    Returns (findings, errors, candidates). *errors* holds one entry per script
    whose LLM scan failed, so callers can surface it instead of treating the
    script as clean. *candidates* are pre-filter hits tagged with the script path.
    """
    parsed_page = urlparse(page_url)
    results = []
    errors = []
    candidates = []

    for tag in soup.find_all("script", src=True):
        src = tag["src"]
        full_url = urljoin(page_url, src)
        parsed_src = urlparse(full_url)

        # Only fetch same-domain scripts, to avoid SSRF against other hosts
        if parsed_src.netloc != parsed_page.netloc:
            continue

        try:
            js_response = safe_get(full_url, headers=headers, timeout=10)
            js_response.raise_for_status()
            scan = scan_code_for_vulnerabilities(
                js_response.text, content_type="js", model=model
            )
            if "error" in scan:
                errors.append({"message": scan["error"], "source": parsed_src.path})
            findings = scan.get("results", [])
            for finding in findings:
                finding["source"] = parsed_src.path
            results.extend(findings)
            candidates.extend(
                _candidate_dict(c, parsed_src.path)
                for c in run_rules(js_response.text, JS)
            )
        except requests.RequestException as e:
            logger.warning("Failed to fetch linked script %s: %s", full_url, e)

    return results, errors, candidates


def _candidate_dict(candidate, source):
    return {"source": source, **asdict(candidate)}


def process_page(url, headers=None, model=OLLAMA_MODEL):
    response = safe_get(url, headers=headers, timeout=10)
    response.raise_for_status()
    parsed_url = urlparse(url)
    raw_html = response.text

    # Parse once; reuse soup for link collection and script fetching
    soup = BeautifulSoup(raw_html, "html.parser")

    html_scan = scan_code_for_vulnerabilities(raw_html, model=model)
    html_findings = html_scan.get("results", [])
    script_findings, code_analysis_errors, script_candidates = fetch_linked_scripts(
        soup, url, headers=headers, model=model
    )

    if "error" in html_scan:
        code_analysis_errors.insert(
            0, {"message": html_scan["error"], "source": "page"}
        )

    prefilter_candidates = [
        _candidate_dict(c, "page") for c in run_rules(raw_html, HTML)
    ]

    page_data = {
        "code_analysis": html_findings + script_findings,
        "code_analysis_errors": code_analysis_errors,
        "cookie_analysis": analyze_cookies_from_response(response),
        "header_analysis": analyze_headers(dict(response.headers)),
        "html_content": base64.b64encode(raw_html.encode("utf-8")).decode("utf-8"),
        "links": [],
        "path": parsed_url.path or "/",
        "prefilter_candidates": prefilter_candidates + script_candidates,
        "response_headers": [f"{k}: {v}" for k, v in response.headers.items()],
    }

    # Collect hrefs from standard and framework-specific link attributes
    # 'to' is scoped to router-link/link/navlink tags to avoid false positives
    seen_links = set()
    for tag in soup.find_all(True):
        attrs_to_check = list(_LINK_ATTRS)
        if tag.name in _ROUTER_TO_TAGS:
            attrs_to_check.append("to")
        for attr in attrs_to_check:
            value = tag.get(attr)
            if value and value not in seen_links:
                seen_links.add(value)
                url_type = categorize_url(value)
                simplified_type = "absolute" if url_type == "absolute" else "relative"
                page_data["links"].append(
                    {
                        "link": value,
                        "type": simplified_type,
                    }
                )

    return page_data, soup


def extract_links(soup, base_url):
    links = []
    parsed_base = urlparse(base_url)
    seen = set()

    link_attrs = _LINK_ATTRS + ["src"]
    for tag in soup.find_all(True):
        attrs_to_check = list(link_attrs)
        if tag.name in _ROUTER_TO_TAGS:
            attrs_to_check.append("to")
        for attr in attrs_to_check:
            href = tag.get(attr)
            if not href or href in seen:
                continue
            seen.add(href)
            url_type = categorize_url(href)

            if url_type in ["absolute", "root-relative", "relative"]:
                try:
                    full_url = urljoin(base_url, href)
                    parsed_url = urlparse(full_url)

                    if parsed_url.netloc == parsed_base.netloc:
                        links.append(full_url)
                except Exception as e:
                    logger.warning("Error processing link %s: %s", href, e)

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
        {"type": "done", "certificate": ..., "robots_txt": ...}  — final event
    """
    parsed_base_url = urlparse(base_url)
    crawled_urls = set()
    queued_urls = {start_url}
    # Frontier stores (url, depth) tuples — depth 0 is the start URL
    frontier = [(start_url, 0)]

    # Merge caller-supplied headers with the default User-Agent
    merged_headers = {**_DEFAULT_HEADERS, **(headers or {})}

    # Retrieve SSL certificate if HTTPS
    certificate = None
    if parsed_base_url.scheme == "https":
        certificate = get_ssl_certificate(parsed_base_url.hostname)

    # Fetch and parse robots.txt at crawl start
    robots_txt = fetch_robots_txt(base_url, headers=merged_headers)

    def _is_allowed(url):
        if not (respect_robots and robots_txt["found"]):
            return True
        path = urlparse(url).path or "/"
        if is_disallowed(path, robots_txt["rules"]):
            logger.info("Skipping %s (disallowed by robots.txt)", url)
            return False
        return True

    while frontier and len(crawled_urls) < max_pages:
        remaining = max_pages - len(crawled_urls)
        to_process = frontier[:remaining]
        frontier = frontier[remaining:]
        batch = [(url, depth) for url, depth in to_process if _is_allowed(url)]

        if not batch:
            continue

        with ThreadPoolExecutor(max_workers=min(max_workers, len(batch))) as executor:
            future_to_url_depth = {
                executor.submit(process_page, url, merged_headers, model): (url, depth)
                for url, depth in batch
            }
            for future in as_completed(future_to_url_depth):
                url, depth = future_to_url_depth[future]
                try:
                    page_data, soup = future.result()
                    crawled_urls.add(url)
                    yield {"page": page_data, "type": "page"}

                    if max_depth is None or depth < max_depth:
                        for new_url in extract_links(soup, base_url):
                            if (
                                new_url not in crawled_urls
                                and new_url not in queued_urls
                            ):
                                queued_urls.add(new_url)
                                frontier.append((new_url, depth + 1))

                except requests.RequestException as e:
                    logger.warning("Failed to fetch %s: %s", url, e)

    yield {"certificate": certificate, "robots_txt": robots_txt, "type": "done"}
