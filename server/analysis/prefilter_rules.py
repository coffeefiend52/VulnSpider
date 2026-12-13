"""
Deterministic pre-filter: named regex rules that flag candidate issues in HTML
and JavaScript before (and independently of) any LLM call.

Rules are cheap to run and reproducible, so they produce candidates a human can
check against the same snippet every time. They are deliberately conservative
about what they claim: a candidate means "look here", not "this is vulnerable".
Anything a regex can't judge (whether a sink receives user input, whether a
message listener checks the origin) is left for the reader or the LLM. The
exception is a markup sink given a fixed literal: it can't carry input, so it
isn't flagged at all.

Rules run on the full content, not the 32 KB slice sent to the model.
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass

HTML = "html"
JS = "js"


@dataclass(frozen=True)
class Rule:
    id: str
    kind: str
    severity: str
    pattern: re.Pattern
    description: str
    recommendation: str
    content_types: frozenset[str]


@dataclass(frozen=True)
class Candidate:
    rule_id: str
    kind: str
    severity: str
    line: int
    snippet: str
    description: str
    recommendation: str


def _rule(
    id: str,
    kind: str,
    severity: str,
    pattern: str,
    description: str,
    recommendation: str,
    content_types: tuple[str, ...] = (HTML, JS),
    flags: int = 0,
) -> Rule:
    return Rule(
        content_types=frozenset(content_types),
        description=description,
        id=id,
        kind=kind,
        pattern=re.compile(pattern, flags),
        recommendation=recommendation,
        severity=severity,
    )


_I = re.IGNORECASE

# A fixed string: a quoted literal, or a template literal with no ${...}
# (which may span lines). Markup sinks fed only these can't carry input, so
# they aren't flagged.
_STATIC = (
    r"(?:'(?:[^'\\\n]|\\.)*'"
    r'|"(?:[^"\\\n]|\\.)*"'
    r"|`(?:[^`\\$]|\\[\s\S]|\$(?!\{))*`)"
)
# Where an assigned literal ends the statement. Not when an operator follows,
# even on the next line, as in `'<b>' + name` or `'<b>'\n  + name`.
_STATEMENT_END = r"[ \t]*(?:[;})]|\n(?!\s*[-+*/%.?\[(,|&^<>=:])|$)"

RULES: tuple[Rule, ...] = (
    _rule(
        "dom-innerhtml",
        "dom-sink",
        "high",
        rf"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)(?!\s*{_STATIC}{_STATEMENT_END})",
        "A non-literal value is assigned to innerHTML/outerHTML, which renders "
        "it as markup, so attacker-controlled input here is a DOM XSS sink.",
        "Use textContent, or sanitize the HTML with a vetted library such as "
        "DOMPurify before assigning it.",
    ),
    _rule(
        "dom-insert-adjacent-html",
        "dom-sink",
        "high",
        rf"\binsertAdjacentHTML\s*\((?!\s*{_STATIC}\s*,\s*{_STATIC}\s*\))",
        "insertAdjacentHTML is given a non-literal value and renders it as markup, "
        "so it is a DOM XSS sink when fed untrusted input.",
        "Use insertAdjacentElement or insertAdjacentText, or sanitize the input first.",
    ),
    _rule(
        "dom-document-write",
        "dom-sink",
        "high",
        rf"\bdocument\.write(?:ln)?\s*\((?!\s*{_STATIC}\s*\))",
        "document.write is given a non-literal value and injects it as markup; it "
        "is a common DOM XSS sink.",
        "Build the nodes with createElement and append them instead.",
    ),
    _rule(
        "dom-location-assign",
        "dom-sink",
        "medium",
        r"\blocation(?:\.href)?\s*=(?!\s*[\"'`])"
        r"|\blocation\.(?:replace|assign)\s*\((?!\s*[\"'`])",
        "Navigation to a non-literal URL can be driven by attacker input "
        "(open redirect, or javascript: URLs).",
        "Validate the destination against an allowlist of schemes and hosts.",
    ),
    _rule(
        "dom-window-open",
        "dom-sink",
        "medium",
        r"\bwindow\.open\s*\((?!\s*[\"'`])",
        "window.open with a non-literal URL can be driven by attacker input.",
        "Validate the URL against an allowlist before opening it.",
    ),
    _rule(
        "js-eval",
        "js-exec",
        "high",
        r"(?<![\w.])eval\s*\(",
        "eval executes a string as code; any attacker-influenced input reaching "
        "it is code execution in the page.",
        "Remove eval. Parse data with JSON.parse and dispatch on values, not code.",
    ),
    _rule(
        "js-new-function",
        "js-exec",
        "high",
        r"\bnew\s+Function\s*\(",
        "new Function compiles a string into code, like eval.",
        "Replace with explicit logic; never build code from strings.",
    ),
    _rule(
        "js-timer-string",
        "js-exec",
        "high",
        r"\bset(?:Timeout|Interval)\s*\(\s*[\"'`]",
        "setTimeout/setInterval with a string argument evaluates it as code.",
        "Pass a function instead of a string.",
    ),
    _rule(
        "js-create-script",
        "js-exec",
        "medium",
        r"\bcreateElement\s*\(\s*[\"']script[\"']\s*\)",
        "Creating script elements at runtime loads code the page did not declare "
        "statically.",
        "Confirm the source is a fixed, trusted URL and add SRI where possible.",
    ),
    _rule(
        "js-message-listener",
        "postmessage",
        "medium",
        r"\baddEventListener\s*\(\s*[\"']message[\"']",
        "A postMessage listener accepts messages from any origin unless it checks "
        "event.origin.",
        "Check event.origin against an explicit allowlist before trusting event.data.",
    ),
    _rule(
        "js-sensitive-storage",
        "storage",
        "medium",
        r"\b(?:local|session)Storage\.setItem\s*\(\s*[\"'][^\"']*"
        r"(?:pass|secret|token|auth|key)[^\"']*[\"']",
        "A sensitive-looking value is written to localStorage/sessionStorage, where "
        "any script on the origin can read it.",
        "Keep credentials in HttpOnly cookies, not web storage.",
        flags=_I,
    ),
    _rule(
        "js-var-declaration",
        "js-style",
        "info",
        r"^\s*var\s+[A-Za-z_$]",
        "var is function-scoped and can leak values across blocks.",
        "Use let or const.",
        flags=re.MULTILINE,
    ),
    _rule(
        "secret-aws-access-key",
        "secret",
        "critical",
        r"\bAKIA[0-9A-Z]{16}\b",
        "Pattern matches an AWS access key ID.",
        "Rotate the key and remove it from client-side code.",
    ),
    _rule(
        "secret-private-key",
        "secret",
        "critical",
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
        "A private key block is embedded in the response.",
        "Rotate the key and remove it from the served content.",
    ),
    _rule(
        "secret-jwt",
        "secret",
        "high",
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        "Pattern matches a JSON Web Token embedded in the content.",
        "Check whether the token is live. Remove tokens from client-side code.",
    ),
    _rule(
        "secret-hardcoded-credential",
        "secret",
        "high",
        r"(?:api[_-]?key|secret|passw(?:or)?d|access[_-]?token)[\"']?\s*[:=]\s*"
        r"[\"'][^\"'\s]{8,}[\"']",
        "A credential-like name is assigned a literal value.",
        "Move the value to server-side configuration and rotate it if it is real.",
        flags=_I,
    ),
    _rule(
        "html-comment-sensitive",
        "comment",
        "low",
        # (?:(?!-->)[\s\S]) keeps each match inside one comment: a plain
        # [\s\S]*? ran on past a comment's end, so a harmless comment was
        # reported for a keyword in a later one, and every comment without a
        # keyword was scanned against the rest of the document.
        r"<!--(?:(?!-->)[\s\S])*?"
        r"(?:password|passwd|secret|api[_-]?key|token|todo|fixme)"
        r"(?:(?!-->)[\s\S])*?-->",
        "An HTML comment mentions credentials or unfinished work, and comments are "
        "sent to every visitor.",
        "Remove the comment from production markup.",
        content_types=(HTML,),
        flags=_I,
    ),
    _rule(
        "html-password-autocomplete",
        "form",
        "medium",
        r"<input(?![^>]*autocomplete\s*=\s*[\"']?off)[^>]*type\s*=\s*[\"']password[\"'][^>]*>",
        "A password field allows browser autofill and caching.",
        'Set autocomplete="new-password" or autocomplete="current-password" '
        "explicitly, and review whether caching is acceptable for this form.",
        content_types=(HTML,),
        flags=_I,
    ),
    _rule(
        "html-password-as-text",
        "form",
        "high",
        r"<input[^>]*name\s*=\s*[\"'][^\"']*pass[^\"']*[\"'][^>]*type\s*=\s*[\"']text[\"']",
        "A field named like a password is rendered as plain text.",
        'Use type="password" so the value is masked.',
        content_types=(HTML,),
        flags=_I,
    ),
    _rule(
        "html-target-blank",
        "link",
        "low",
        r"<a\b(?=[^>]*target\s*=\s*[\"']_blank[\"'])(?![^>]*rel\s*=\s*[\"'][^\"']*noopener)[^>]*>",
        "A link opens a new tab without rel=noopener, letting the new page reach "
        "window.opener.",
        'Add rel="noopener noreferrer".',
        content_types=(HTML,),
        flags=_I,
    ),
    _rule(
        "html-javascript-href",
        "link",
        "medium",
        r"\bhref\s*=\s*[\"']\s*javascript:",
        "A javascript: URL in an href runs script on click.",
        "Attach an event listener instead, or use a real URL.",
        content_types=(HTML,),
        flags=_I,
    ),
    _rule(
        "html-http-form-action",
        "form",
        "medium",
        r"<form[^>]*action\s*=\s*[\"']http://",
        "A form submits over plain HTTP, exposing the data in transit.",
        "Use an https:// action.",
        content_types=(HTML,),
        flags=_I,
    ),
    _rule(
        "html-http-script-src",
        "script:external",
        "medium",
        r"<script[^>]*src\s*=\s*[\"']http://",
        "A script is loaded over plain HTTP and can be tampered with in transit.",
        "Load the script over https://.",
        content_types=(HTML,),
        flags=_I,
    ),
    _rule(
        "html-cdn-script-no-sri",
        "package",
        "low",
        r"<script\b(?![^>]*integrity\s*=)[^>]*\bsrc\s*=\s*[\"']https?://",
        "A script loaded from another origin has no Subresource Integrity hash, so "
        "a compromised CDN can change it.",
        "Add integrity and crossorigin attributes.",
        content_types=(HTML,),
        flags=_I,
    ),
    _rule(
        "html-inline-handler",
        "script:in-element",
        "high",
        r"<[a-z][^>]*\son(?:error|load|click|mouseover|focus|submit|change)\s*=",
        "An inline event handler attribute runs script from the markup.",
        "Attach handlers from script, and avoid inline handlers so a CSP can block "
        "inline script.",
        content_types=(HTML,),
        flags=_I,
    ),
)

# Rules for sinks that render a value as markup (see _STATIC).
MARKUP_SINK_RULES = frozenset(
    {"dom-document-write", "dom-innerhtml", "dom-insert-adjacent-html"}
)

_SNIPPET_MAX = 200


class _Lines:
    """Line lookup for one piece of content. The newline offsets are found
    once, on first use, rather than counted from the start of the content
    for every match, which was slow on big scripts with many matches."""

    def __init__(self, content: str):
        self._content = content
        self._newlines: list[int] | None = None

    def snippet(self, start: int) -> tuple[int, str]:
        """The 1-based line containing offset *start*, and that line."""
        if self._newlines is None:
            self._newlines = [m.start() for m in re.finditer("\n", self._content)]
        index = bisect.bisect_left(self._newlines, start)
        line_start = self._newlines[index - 1] + 1 if index else 0
        line_end = (
            self._newlines[index] if index < len(self._newlines) else len(self._content)
        )
        line = self._content[line_start:line_end].strip()
        if len(line) > _SNIPPET_MAX:
            line = line[:_SNIPPET_MAX] + "…"
        return index + 1, line


def run_rules(content: str, content_type: str = HTML) -> list[Candidate]:
    """Return one Candidate per (rule, line) match in *content*."""
    candidates: list[Candidate] = []
    lines = _Lines(content)
    for rule in RULES:
        if content_type not in rule.content_types:
            continue
        seen_lines: set[int] = set()
        for match in rule.pattern.finditer(content):
            line, snippet = lines.snippet(match.start())
            if line in seen_lines:
                continue
            seen_lines.add(line)
            candidates.append(
                Candidate(
                    description=rule.description,
                    kind=rule.kind,
                    line=line,
                    recommendation=rule.recommendation,
                    rule_id=rule.id,
                    severity=rule.severity,
                    snippet=snippet,
                )
            )
    return candidates
