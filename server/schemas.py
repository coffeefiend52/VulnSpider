"""
Marshmallow schemas describing the JSON the server actually sends to the
client: the /crawl SSE events, and the /models response.

This is the single source of truth for that shape. ``export_schema.py`` dumps
these to JSON Schema, which the client's ``npm run gen:types`` compiles into
client/src/types.generated.ts — so the two sides can't silently drift the way
the /crawl route and the vulnerabilities shape once did.

Classes here are named after the entity they describe (``Site``, not
``SiteSchema``) because marshmallow-jsonschema uses the class name verbatim
as the JSON Schema definition key, which becomes the generated TS type name.

app.py also runs every outgoing SSE event through these schemas (dump, then
load) before it hits the wire, so a payload that stops matching the schema
surfaces as an error instead of silently reaching the client malformed.
"""

from marshmallow import Schema, fields, validate

from crawler.crawler import SKIP_REASONS
from db import CHECKLIST_STATUSES, SCAN_STATUSES

_SEVERITY = validate.OneOf(["critical", "high", "medium", "low", "info"])

_FINDING_TYPE = validate.OneOf(
    [
        "comment",
        "form",
        "link",
        "package",
        "secret",
        "script:external",
        "script:internal",
        "script:in-element",
    ]
)

# "lines" is either a single line number or a list of them — no single JSON
# Schema "type" expresses that, so it's given an explicit mapping here.
_LINES_TYPE_MAPPING = {
    "oneOf": [
        {"type": "integer"},
        {"items": {"type": "integer"}, "type": "array"},
    ]
}

# The certificate payload is Python's ssl.getpeercert() plus a few derived
# fields (see crawler/ssl_utils.py), or an error report — an open-ended
# object; the client's CertificatePanel reads the few fields it shows. It's None
# for non-HTTPS sites, so "null" has to be listed explicitly here — a custom
# _jsonschema_type_mapping bypasses marshmallow-jsonschema's usual allow_none
# handling.
_OPEN_OBJECT_TYPE_MAPPING = {
    "additionalProperties": True,
    "type": ["object", "null"],
}


class Vulnerability(Schema):
    severity = fields.Str(required=True, validate=_SEVERITY)
    description = fields.Str(required=True)
    recommendation = fields.Str(required=True)


class CodeFinding(Schema):
    type = fields.Str(required=True, validate=_FINDING_TYPE)
    # "page" for the page's HTML, else the path of the script it was found in;
    # "lines" count within that source.
    source = fields.Str(required=True)
    content = fields.Str(required=True)
    lines = fields.Raw(
        metadata={"_jsonschema_type_mapping": _LINES_TYPE_MAPPING}, required=True
    )
    vulnerabilities = fields.List(fields.Nested(Vulnerability), required=True)
    # The checklist item it belongs to (see db.annotate_fingerprints); only
    # findings with vulnerabilities have one.
    fingerprint = fields.Str()


class CodeAnalysisError(Schema):
    source = fields.Str(required=True)
    message = fields.Str(required=True)


class TruncatedSource(Schema):
    """Content only partly sent to the LLM (rule checks still saw all of it)."""

    source = fields.Str(required=True)
    analyzed_chars = fields.Int(required=True)
    total_chars = fields.Int(required=True)


class Link(Schema):
    type = fields.Str(required=True, validate=validate.OneOf(["absolute", "relative"]))
    link = fields.Str(required=True)


class HeaderFinding(Schema):
    header = fields.Str(required=True)
    present = fields.Bool(required=True)
    value = fields.Str(allow_none=True, required=True)
    severity = fields.Str(required=True, validate=_SEVERITY)
    description = fields.Str(required=True)
    recommendation = fields.Str(required=True)
    fingerprint = fields.Str()


class CookieIssue(Schema):
    severity = fields.Str(required=True, validate=_SEVERITY)
    attribute = fields.Str(required=True)
    description = fields.Str(required=True)
    recommendation = fields.Str(required=True)
    fingerprint = fields.Str()


class CookieFinding(Schema):
    name = fields.Str(required=True)
    raw = fields.Str(required=True)
    issues = fields.List(fields.Nested(CookieIssue), required=True)


class PrefilterCandidate(Schema):
    source = fields.Str(required=True)
    rule_id = fields.Str(required=True)
    kind = fields.Str(required=True)
    severity = fields.Str(required=True, validate=_SEVERITY)
    line = fields.Int(required=True)
    snippet = fields.Str(required=True)
    description = fields.Str(required=True)
    recommendation = fields.Str(required=True)
    fingerprint = fields.Str()


class Site(Schema):
    path = fields.Str(required=True)
    html_content = fields.Str(required=True)
    links = fields.List(fields.Nested(Link), required=True)
    # "K: V" strings, one per response header — not a dict, since a header can
    # legally repeat (e.g. multiple Set-Cookie values) and a dict would lose that.
    response_headers = fields.List(fields.Str(), required=True)
    code_analysis = fields.List(fields.Nested(CodeFinding), required=True)
    code_analysis_errors = fields.List(fields.Nested(CodeAnalysisError), required=True)
    prefilter_candidates = fields.List(fields.Nested(PrefilterCandidate), required=True)
    header_analysis = fields.List(fields.Nested(HeaderFinding), required=True)
    cookie_analysis = fields.List(fields.Nested(CookieFinding), required=True)
    truncated_sources = fields.List(fields.Nested(TruncatedSource), required=True)


class RobotsTxtRule(Schema):
    user_agent = fields.Str(required=True)
    disallowed = fields.List(fields.Str(), required=True)
    allowed = fields.List(fields.Str(), required=True)


class RobotsTxtResult(Schema):
    found = fields.Bool(required=True)
    raw = fields.Str(allow_none=True, required=True)
    rules = fields.List(fields.Nested(RobotsTxtRule), required=True)
    sitemaps = fields.List(fields.Str(), required=True)
    # Seconds; robots.txt allows fractions ("Crawl-delay: 0.5").
    crawl_delay = fields.Float(allow_none=True, required=True)
    # The server errored or didn't answer, so per RFC 9309 the site counts
    # as fully disallowed (only enforced when respecting robots.txt).
    unreachable = fields.Bool(required=True)


class SsePageEvent(Schema):
    type = fields.Str(required=True, validate=validate.OneOf(["page"]))
    page = fields.Nested(Site, required=True)


class SseDoneEvent(Schema):
    type = fields.Str(required=True, validate=validate.OneOf(["done"]))
    certificate = fields.Raw(
        allow_none=True,
        metadata={"_jsonschema_type_mapping": _OPEN_OBJECT_TYPE_MAPPING},
        required=True,
    )
    robots_txt = fields.Nested(RobotsTxtResult, allow_none=True, required=True)
    # Links still queued when max_pages was reached.
    pages_not_visited = fields.Int(required=True)


class SseSkippedEvent(Schema):
    """A page that was found but produced no results, and why."""

    type = fields.Str(required=True, validate=validate.OneOf(["skipped"]))
    url = fields.Str(required=True)
    path = fields.Str(required=True)
    reason = fields.Str(required=True, validate=validate.OneOf(SKIP_REASONS))
    message = fields.Str(required=True)


class SseErrorEvent(Schema):
    type = fields.Str(required=True, validate=validate.OneOf(["error"]))
    message = fields.Str(required=True)


class SseStartedEvent(Schema):
    """First event of a scan: where it's saved, so it can be reopened."""

    type = fields.Str(required=True, validate=validate.OneOf(["started"]))
    scan_id = fields.Int(required=True)
    target_id = fields.Int(required=True)


class ModelsResponse(Schema):
    models = fields.List(fields.Str(), required=True)
    default = fields.Str(required=True)


class SessionResponse(Schema):
    username = fields.Str(required=True)


class Target(Schema):
    id = fields.Int(required=True)
    base_url = fields.Str(required=True)
    created_at = fields.Str(required=True)
    scan_count = fields.Int(required=True)


class Scan(Schema):
    id = fields.Int(required=True)
    started_at = fields.Str(required=True)
    finished_at = fields.Str(allow_none=True, required=True)
    options = fields.Dict(
        keys=fields.Str(), required=True, values=fields.Raw(allow_none=True)
    )
    status = fields.Str(required=True, validate=validate.OneOf(SCAN_STATUSES))
    # None for scans recorded before these were tracked.
    page_count = fields.Int(allow_none=True, required=True)
    skipped_count = fields.Int(allow_none=True, required=True)


class ScanSummary(Scan):
    target_id = fields.Int(required=True)
    base_url = fields.Str(required=True)
    # False for scans recorded before results were saved: only their
    # checklist items are left.
    results_stored = fields.Bool(required=True)


class ScanResults(Schema):
    """A saved scan, or the part of it after the "after" the client sent."""

    scan = fields.Nested(ScanSummary, required=True)
    pages = fields.List(fields.Nested(Site), required=True)
    skipped = fields.List(fields.Nested(SseSkippedEvent), required=True)
    done = fields.Nested(SseDoneEvent, allow_none=True, required=True)
    # Pass as ?after= to get only what arrives later.
    last_seq = fields.Int(required=True)


class ChecklistItem(Schema):
    fingerprint = fields.Str(required=True)
    kind = fields.Str(required=True)
    # "site": a response header or cookie; "script": code in a linked script
    # (resource is its path); "page": code in a page's own HTML.
    scope = fields.Str(
        required=True, validate=validate.OneOf(["site", "script", "page"])
    )
    resource = fields.Str(required=True)
    # Pages the item was seen on in the latest scan that saw it.
    pages = fields.List(fields.Str(), required=True)
    # What the target's most recent scan made of it; see db.list_checklist.
    in_latest_scan = fields.Str(
        required=True, validate=validate.OneOf(["found", "missing", "not_checked"])
    )
    title = fields.Str(required=True)
    severity = fields.Str(required=True, validate=_SEVERITY)
    status = fields.Str(
        required=True, validate=validate.OneOf(list(CHECKLIST_STATUSES))
    )
    notes = fields.Str(required=True)
    first_seen_scan_id = fields.Int(required=True)
    last_seen_scan_id = fields.Int(required=True)


class TargetsResponse(Schema):
    targets = fields.List(fields.Nested(Target), required=True)


class ScansResponse(Schema):
    scans = fields.List(fields.Nested(Scan), required=True)


class ChecklistResponse(Schema):
    items = fields.List(fields.Nested(ChecklistItem), required=True)


# Keyed by the SSE event's "type" field, for dispatch in app.py.
SSE_EVENT_SCHEMAS = {
    "done": SseDoneEvent,
    "error": SseErrorEvent,
    "page": SsePageEvent,
    "skipped": SseSkippedEvent,
    "started": SseStartedEvent,
}
