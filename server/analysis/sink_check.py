"""
Check the model's sink and redirect claims against the code they quote.

The model sometimes reports an innerHTML (or insertAdjacentHTML,
document.write) XSS sink that only ever receives fixed markup, even inventing
a data flow to it ("the email field's value is used to set innerHTML" when
the value goes into a fetch body). The prompt says not to, but a small model
doesn't always listen.

So once a finding is anchored to its real source lines, each of its
vulnerabilities that is about a markup sink is checked with the same
deterministic rules the pre-filter uses: if the lines do contain markup
sinks and every one of them is given a fixed literal, the claim isn't
supported by the code and is dropped. If any sink there takes a value that
can vary, or there is no sink in the lines to check, the claim is kept.

Redirect claims are checked the same way. The model reads the checklist's
location.href item into a plain HTML link and reports an open redirect for
<a href="https://..."> because its href is "a non-literal value", while
quoting the literal URL. If the lines have no script navigation (location,
window.open, an href set from script) and every href in them is a fixed URL,
the claim is dropped. A link whose query string carries a URL or path, like
/redirect?url=/admin, keeps it: that hints at a redirect on the server.
"""

import logging
import re

from analysis.prefilter_rules import JS, MARKUP_SINK_RULES, run_rules

logger = logging.getLogger(__name__)

# A vulnerability is about a markup sink if its description names one.
_SINK_NAME = re.compile(
    r"\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write(?:ln)?)\b"
)
# Every markup sink in code, whatever it is given.
_SINK_SITE = re.compile(
    r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)"
    r"|\binsertAdjacentHTML\s*\("
    r"|\bdocument\.write(?:ln)?\s*\("
)


def only_fixed_markup_sinks(code: str) -> bool:
    """Whether *code* has markup sinks and every one is given a fixed literal."""
    if not _SINK_SITE.search(code):
        return False
    return not any(c.rule_id in MARKUP_SINK_RULES for c in run_rules(code, JS))


def _drop_claims(finding: dict, claim: re.Pattern, reason: str) -> dict | None:
    """Remove *finding*'s vulnerabilities whose description matches *claim*.
    None if that leaves no vulnerabilities."""
    kept = [v for v in finding["vulnerabilities"] if not claim.search(v["description"])]
    if len(kept) == len(finding["vulnerabilities"]):
        return finding
    logger.info(
        "Dropped %d model claim(s) of %s (lines %s)",
        len(finding["vulnerabilities"]) - len(kept),
        reason,
        finding["lines"],
    )
    return {**finding, "vulnerabilities": kept} if kept else None


def drop_unsupported_sink_claims(finding: dict, source: str) -> dict | None:
    """Remove *finding*'s markup-sink vulnerabilities that *source* (the real
    lines it was anchored to) shows only get fixed markup. None if that
    leaves no vulnerabilities."""
    if not only_fixed_markup_sinks(source):
        return finding
    return _drop_claims(
        finding, _SINK_NAME, "a markup sink that only gets fixed markup"
    )


# A vulnerability is about a redirect if its description says so, names a
# navigation sink, or says an href isn't literal; and doesn't name a markup
# sink, so a real innerHTML finding beside a fixed link is never dropped.
_REDIRECT_CLAIM = re.compile(
    r"^(?!.*\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write))"
    r".*(?:redirect|malicious (?:site|website|page|url|domain)"
    r"|\blocation\.(?:href|replace|assign)\b|\bwindow\.open\b"
    r"|\bhref\b.*\bnon-literal|\bnon-literal\b.*\bhref\b)",
    re.IGNORECASE | re.DOTALL,
)
# Script that navigates, or sets a URL from script.
_NAVIGATION = re.compile(
    r"\blocation\b\s*(?:=(?!=)|\.\s*(?:href|replace|assign)\b)"
    r"|\bwindow\.open\s*\("
    r"|\.\s*href\s*=(?!=)"
    r"|\bsetAttribute\s*\(\s*[\"']href",
    re.IGNORECASE,
)
_HREF = re.compile(r"\bhref\s*=", re.IGNORECASE)
_QUOTED_HREF = re.compile(r"\bhref\s*=\s*([\"'])(.*?)\1", re.IGNORECASE | re.DOTALL)
# Template syntax, or a quote closed early for concatenation ('href="' + url).
_NOT_FIXED = re.compile(r"\$\{|\{\{|<%|[\"']")
# A query parameter whose value is a URL or a path.
_URL_PARAMETER = re.compile(r"[?&][^=&#]*=\s*(?:[a-z][a-z0-9+.-]*:|/|%2f)", re.I)
# A scheme other than one that only navigates (javascript:, data:, ...).
_OTHER_SCHEME = re.compile(r"^\s*(?!(?:https?|mailto|tel):)[a-z][a-z0-9+.-]*:", re.I)


def _is_fixed_url(url: str) -> bool:
    return not (
        _NOT_FIXED.search(url) or _URL_PARAMETER.search(url) or _OTHER_SCHEME.match(url)
    )


def only_fixed_links(code: str) -> bool:
    """Whether *code* has links, no script navigation, and every link's href
    is a fixed http(s) or relative URL that doesn't pass a URL on."""
    if _NAVIGATION.search(code):
        return False
    hrefs = _QUOTED_HREF.findall(code)
    if not hrefs or len(hrefs) != len(_HREF.findall(code)):
        return False
    return all(_is_fixed_url(url) for _, url in hrefs)


def drop_unsupported_redirect_claims(finding: dict, source: str) -> dict | None:
    """Remove *finding*'s redirect vulnerabilities when *source* (the real
    lines it was anchored to) only has fixed links. None if that leaves no
    vulnerabilities."""
    if not only_fixed_links(source):
        return finding
    return _drop_claims(finding, _REDIRECT_CLAIM, "a redirect from a fixed link")


def drop_unsupported_claims(finding: dict, source: str) -> dict | None:
    """Both checks above, in turn. None if no vulnerabilities are left."""
    finding = drop_unsupported_sink_claims(finding, source)
    if finding is None:
        return None
    return drop_unsupported_redirect_claims(finding, source)
