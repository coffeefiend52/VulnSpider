"""Turn a TLS certificate report (crawler/ssl_utils.py) into checklist findings.

Each finding's "key" identifies the issue across scans, so it must not
change between runs: it uses OpenSSL's reason ("self-signed certificate"),
never the full message (which includes OpenSSL's source line), and the kind of
expiry problem, never the day count.
"""

# Errors that mean the certificate was examined. The others (timeout,
# connection refused, ...) mean nothing is known about it.
_EXAMINED_ERRORS = ("certificate_verification_failed", "ssl_error")

_EXPIRING_DAYS = 30


def certificate_was_examined(report: dict | None) -> bool:
    """Whether *report* says anything about the certificate, good or bad."""
    if not report:
        return False
    return report.get("error") is None or report["error"] in _EXAMINED_ERRORS


def certificate_findings(report: dict | None) -> list[dict]:
    """Findings for *report*: dicts of key, title, severity, description and
    recommendation. Empty for a sound certificate, or one never examined."""
    if not certificate_was_examined(report):
        return []
    error = report.get("error")
    reason = report.get("reason") or report.get("detail") or error

    if error == "certificate_verification_failed":
        return [
            {
                "description": (
                    f"The certificate failed verification: {reason}. Browsers "
                    "show visitors a security warning, and visitors who click "
                    "through can't tell this server from an impostor."
                ),
                "key": f"untrusted: {reason}",
                "recommendation": (
                    "Serve a certificate from a trusted CA (e.g. Let's Encrypt) "
                    "that is valid for this hostname, with its full chain."
                ),
                "severity": "medium",
                "title": f"TLS certificate not trusted ({reason})",
            }
        ]
    if error == "ssl_error":
        return [
            {
                "description": f"The TLS handshake failed: {reason}.",
                "key": f"handshake: {reason}",
                "recommendation": (
                    "Support TLS 1.2 or later with current cipher suites, and "
                    "check the server's TLS configuration."
                ),
                "severity": "medium",
                "title": f"TLS handshake failed ({reason})",
            }
        ]

    findings = []
    days = report.get("expiry_days")
    if report.get("expired"):
        findings.append(
            {
                "description": f"The certificate expired {abs(days or 0)} day(s) ago.",
                "key": "expired",
                "recommendation": "Renew the certificate, and automate renewal.",
                "severity": "high",
                "title": "TLS certificate expired",
            }
        )
    elif days is not None and days <= _EXPIRING_DAYS:
        findings.append(
            {
                "description": f"The certificate expires in {days} day(s).",
                "key": "expiring",
                "recommendation": "Renew the certificate, and automate renewal.",
                "severity": "low",
                "title": "TLS certificate expires soon",
            }
        )
    if report.get("weak_algorithm"):
        findings.append(
            {
                "description": (
                    "The certificate is signed with a weak algorithm "
                    f"({report.get('signatureAlgorithm')})."
                ),
                "key": "weak-algorithm",
                "recommendation": (
                    "Reissue the certificate signed with SHA-256 or better."
                ),
                "severity": "medium",
                "title": "TLS certificate uses a weak signature algorithm",
            }
        )
    return findings
