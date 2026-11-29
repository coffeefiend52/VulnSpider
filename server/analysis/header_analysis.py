"""
Static rules-based analyzer for HTTP response headers.
Flags missing or misconfigured security headers.
"""

from __future__ import annotations

import re


def _validate_hsts(value: str) -> tuple[str, str] | None:
    lower = value.lower()
    match = re.search(r"max-age=(\d+)", lower)
    if not match:
        return (
            "high",
            "HSTS header is present but max-age is missing or malformed.",
        )
    max_age = int(match.group(1))
    if max_age < 31_536_000:
        return (
            "medium",
            f"HSTS max-age is {max_age}s which is less than one year (31536000). "
            "Increase it for stronger protection.",
        )
    return None


_SEVERITY_RANK = {"critical": 4, "high": 3, "info": 0, "low": 1, "medium": 2}

# Script sources that let any host (or inline data) supply script.
_BROAD_SCRIPT_SOURCES = {"*", "blob:", "data:", "http:", "https:"}
_HASH_PREFIXES = ("'nonce-", "'sha256-", "'sha384-", "'sha512-")


def _parse_csp(value: str) -> list[dict[str, list[str]]]:
    """Split a CSP header into policies, each {directive: [sources]}.

    Several policies can arrive comma-joined (repeated headers). Each is
    enforced, so the page gets the strictest combination of them.
    """
    policies = []
    for policy in value.split(","):
        directives: dict[str, list[str]] = {}
        for part in policy.split(";"):
            tokens = part.split()
            # The first occurrence of a directive wins; repeats are ignored.
            if tokens and tokens[0].lower() not in directives:
                directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]
        if directives:
            policies.append(directives)
    return policies


def _csp_policy_issues(directives: dict[str, list[str]]) -> dict[str, tuple]:
    """Weaknesses in one CSP policy, keyed by issue: {key: (severity, text)}."""
    issues = {}
    script = directives.get("script-src", directives.get("default-src"))
    if script is None:
        issues["no-script-src"] = (
            "medium",
            "it has no script-src or default-src directive, so it doesn't "
            "restrict where scripts load from",
        )
    else:
        nonce_or_hash = any(s.startswith(_HASH_PREFIXES) for s in script)
        strict_dynamic = "'strict-dynamic'" in script
        # Browsers ignore 'unsafe-inline' when a nonce or hash is present.
        if "'unsafe-inline'" in script and not nonce_or_hash:
            issues["unsafe-inline"] = (
                "high",
                "script-src allows 'unsafe-inline', so injected inline scripts "
                "run and the policy doesn't stop XSS",
            )
        if "'unsafe-eval'" in script:
            issues["unsafe-eval"] = (
                "medium",
                "script-src allows 'unsafe-eval', so strings can be run as code "
                "with eval() and similar",
            )
        # 'strict-dynamic' makes browsers ignore host and scheme sources.
        broad = sorted(
            s for s in script if s in _BROAD_SCRIPT_SOURCES or s.startswith("*.")
        )
        if broad and not strict_dynamic:
            issues["broad-script-src"] = (
                "high",
                f"script-src allows {', '.join(broad)}, so scripts can load from "
                "hosts an attacker controls",
            )
        if (nonce_or_hash or strict_dynamic) and "base-uri" not in directives:
            issues["no-base-uri"] = (
                "medium",
                "base-uri isn't set, so an injected <base> tag can point the "
                "page's relative script URLs at another host",
            )
    plugins = directives.get("object-src", directives.get("default-src"))
    if plugins is None or "*" in plugins:
        issues["object-src"] = (
            "low",
            "object-src isn't restricted, so plugin content (<object>, <embed>) "
            "can load from anywhere",
        )
    return issues


def _validate_csp(value: str) -> tuple[str, str] | None:
    policies = _parse_csp(value)
    if not policies:
        return ("high", "Content-Security-Policy is present but empty.")
    # With several policies, a weakness only counts if every policy has it.
    per_policy = [_csp_policy_issues(p) for p in policies]
    shared = [key for key in per_policy[0] if all(key in i for i in per_policy)]
    if not shared:
        return None
    issues = [per_policy[0][key] for key in shared]
    worst = max((sev for sev, _ in issues), key=_SEVERITY_RANK.__getitem__)
    details = "; ".join(text for _, text in issues)
    return (worst, f"Content-Security-Policy is weakened: {details}.")


def _frame_ancestors_set(csp_value: str | None) -> bool:
    return bool(csp_value) and any(
        "frame-ancestors" in p for p in _parse_csp(csp_value)
    )


def _validate_xfo(value: str) -> tuple[str, str] | None:
    upper = value.strip().upper()
    if upper not in ("DENY", "SAMEORIGIN"):
        return (
            "medium",
            f"X-Frame-Options value '{value}' is not a recognised directive. Use DENY "
            f"or SAMEORIGIN.",
        )
    return None


def _validate_xcto(value: str) -> tuple[str, str] | None:
    if value.strip().lower() != "nosniff":
        return (
            "medium",
            f"X-Content-Type-Options should be 'nosniff', got '{value}'.",
        )
    return None


_RULES: list[dict] = [
    {
        "description": (
            "Content-Security-Policy (CSP) controls which resources a browser may load "
            "for "
            "a given page. Its absence leaves the page open to Cross-Site Scripting "
            "(XSS) "
            "and data-injection attacks."
        ),
        "header": "Content-Security-Policy",
        "recommendation": (
            "Add a Content-Security-Policy header. Start with a restrictive baseline "
            "such as "
            "\"default-src 'self'\" and expand directives only as required."
        ),
        "severity_missing": "high",
        "validate": _validate_csp,
    },
    {
        "description": (
            "HTTP Strict-Transport-Security (HSTS) instructs browsers to connect "
            "exclusively "
            "over HTTPS, preventing protocol-downgrade and man-in-the-middle attacks."
        ),
        "header": "Strict-Transport-Security",
        "recommendation": (
            "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'. "
            "Ensure the site is fully HTTPS before enabling this header."
        ),
        "severity_missing": "high",
        "validate": _validate_hsts,
    },
    {
        "description": (
            "X-Frame-Options prevents the page from being embedded in an <iframe>, "
            "mitigating clickjacking attacks."
        ),
        "header": "X-Frame-Options",
        "recommendation": (
            "Set 'X-Frame-Options: DENY' (or 'SAMEORIGIN' if same-origin framing is "
            "required). "
            "Alternatively, use the 'frame-ancestors' directive in "
            "Content-Security-Policy."
        ),
        "severity_missing": "medium",
        "validate": _validate_xfo,
    },
    {
        "description": (
            "X-Content-Type-Options: nosniff prevents browsers from MIME-sniffing a "
            "response "
            "away from the declared content type, reducing the risk of drive-by "
            "downloads and "
            "content-type confusion attacks."
        ),
        "header": "X-Content-Type-Options",
        "recommendation": "Set 'X-Content-Type-Options: nosniff'.",
        "severity_missing": "medium",
        "validate": _validate_xcto,
    },
    {
        "description": (
            "Referrer-Policy controls how much referrer information is included with "
            "requests. "
            "Without it, browsers may leak sensitive URL paths or query parameters to "
            "third-party origins."
        ),
        "header": "Referrer-Policy",
        "recommendation": (
            "Add 'Referrer-Policy: strict-origin-when-cross-origin' or a stricter "
            "value "
            "such as 'no-referrer'."
        ),
        "severity_missing": "low",
    },
    {
        "description": (
            "Permissions-Policy (formerly Feature-Policy) restricts access to browser "
            "APIs "
            "such as camera, microphone, and geolocation. Its absence means the page "
            "may grant "
            "the broadest possible permissions."
        ),
        "header": "Permissions-Policy",
        "recommendation": (
            "Add a Permissions-Policy header that disables APIs your site does not "
            "use, e.g. "
            "'Permissions-Policy: camera=(), microphone=(), geolocation=()'."
        ),
        "severity_missing": "low",
    },
]


def _hsts_over_http(value: str | None) -> dict:
    return {
        "description": (
            "This page is served over plain HTTP, so its traffic can be read or "
            "changed in transit. Strict-Transport-Security can't help here: "
            "browsers ignore it on HTTP responses."
        ),
        "header": "Strict-Transport-Security",
        "present": value is not None,
        "recommendation": (
            "Serve the site over HTTPS, redirect every HTTP request to HTTPS, and "
            "send Strict-Transport-Security from the HTTPS responses."
        ),
        "severity": "high",
        "value": value,
    }


def analyze_headers(headers: dict, scheme: str = "https") -> list[dict]:
    """
    Analyze HTTP response headers for missing or misconfigured security headers.

    Args:
        headers: Mapping of header name to value (case-insensitive lookup).
        scheme: The page's URL scheme. Over "http", HSTS is reported as the
            page not being on HTTPS, since browsers ignore HSTS there.

    X-Frame-Options isn't required when the CSP sets frame-ancestors, which
    supersedes it (browsers then ignore X-Frame-Options).

    Returns:
        List of finding dicts. Each dict contains:
          - header         (str)       : canonical header name
          - present        (bool)      : whether the header was found in the response
          - value          (str|None)  : the header's value, or None if absent
          - severity       (str)       : 'high' | 'medium' | 'low'
          - description    (str)       : explanation of the issue
          - recommendation (str)       : remediation advice
    """
    normalized = {k.lower(): v for k, v in headers.items()}
    findings = []

    csp = normalized.get("content-security-policy")

    for rule in _RULES:
        header_lower = rule["header"].lower()
        value = normalized.get(header_lower)

        if header_lower == "strict-transport-security" and scheme == "http":
            findings.append(_hsts_over_http(value))
            continue
        if header_lower == "x-frame-options" and _frame_ancestors_set(csp):
            continue

        if value is None:
            description = rule["description"]
            if (
                header_lower == "content-security-policy"
                and "content-security-policy-report-only" in normalized
            ):
                description += (
                    " A Content-Security-Policy-Report-Only header is present, "
                    "but it only reports violations; it doesn't block anything."
                )
            findings.append(
                {
                    "description": description,
                    "header": rule["header"],
                    "present": False,
                    "recommendation": rule["recommendation"],
                    "severity": rule["severity_missing"],
                    "value": None,
                }
            )
        else:
            validator = rule.get("validate")
            if validator:
                issue = validator(value)
                if issue:
                    sev, detail = issue
                    findings.append(
                        {
                            "description": detail,
                            "header": rule["header"],
                            "present": True,
                            "recommendation": rule["recommendation"],
                            "severity": sev,
                            "value": value,
                        }
                    )
            # Header present with no validator (or passing validation) → no finding

    return findings
