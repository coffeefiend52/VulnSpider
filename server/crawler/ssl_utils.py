import logging
import socket
import ssl
from datetime import UTC, datetime

import certifi

from crawler.url_utils import resolve_allowed_address

logger = logging.getLogger(__name__)

# strptime format used by ssl.getpeercert() for notBefore / notAfter
_SSL_DATE_FMT = "%b %d %H:%M:%S %Y %Z"

# Signature algorithms considered weak
_WEAK_ALGORITHMS = {"md5", "sha1"}


def _analyze_certificate(cert: dict) -> dict:
    """
    Enrich a raw peercert dict with derived security findings.

    Adds:
      - ``expires_at``   ISO-8601 expiry timestamp
      - ``expired``      bool — True if the cert is already past its notAfter date
      - ``expiry_days``  int — days until expiry (negative if already expired)
      - ``weak_algorithm`` bool — True if the signature algorithm uses MD5 or SHA-1
      - ``issues``       list of human-readable problem strings
    """
    issues = []
    now = datetime.now(UTC)

    # Expiry
    expires_at = None
    expiry_days = None
    expired = False
    not_after_raw = cert.get("notAfter")
    if not_after_raw:
        try:
            expires_at_dt = datetime.strptime(not_after_raw, _SSL_DATE_FMT).replace(
                tzinfo=UTC
            )
            expires_at = expires_at_dt.isoformat()
            expiry_days = (expires_at_dt - now).days
            expired = expiry_days < 0
            if expired:
                issues.append(f"Certificate expired {abs(expiry_days)} day(s) ago")
            elif expiry_days <= 30:
                issues.append(f"Certificate expires in {expiry_days} day(s)")
        except ValueError:
            logger.warning(
                "Could not parse certificate notAfter date: %s", not_after_raw
            )

    # Weak signature algorithm
    sig_alg = (cert.get("signatureAlgorithm") or "").lower()
    weak_algorithm = any(weak in sig_alg for weak in _WEAK_ALGORITHMS)
    if weak_algorithm:
        issues.append(f"Weak signature algorithm: {cert.get('signatureAlgorithm')}")

    return {
        **cert,
        "expires_at": expires_at,
        "expired": expired,
        "expiry_days": expiry_days,
        "weak_algorithm": weak_algorithm,
        "issues": issues,
    }


def get_ssl_certificate(hostname, port=443):
    """Retrieve and analyse SSL certificate info for an HTTPS host.

    Connects to an address vetted by resolve_allowed_address, the same way the
    crawler's HTTP requests do, so DNS rebinding can't point this at an
    internal TLS service. The certificate is still checked against *hostname*.
    """
    address = resolve_allowed_address(hostname)
    if address is None:
        logger.warning("Not fetching certificate for %s: no allowed address", hostname)
        return {
            "detail": (
                f"{hostname} does not resolve to a public address "
                "or an allowed network"
            ),
            "error": "disallowed_address",
            "issues": [],
        }
    try:
        # Same CA bundle requests uses for the crawl itself, so this check
        # agrees with it. The OS store can lack CAs (seen on Windows), which
        # made every HTTPS site report "verification failed".
        ctx = ssl.create_default_context(cafile=certifi.where())
        with socket.create_connection((address, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
        return _analyze_certificate(cert)
    except ssl.SSLCertVerificationError as e:
        logger.warning("SSL certificate verification failed for %s: %s", hostname, e)
        return {
            "detail": str(e),
            "error": "certificate_verification_failed",
            "issues": [str(e)],
            # Just OpenSSL's reason, e.g. "self-signed certificate"; detail
            # also carries the OpenSSL source line, which varies by build.
            "reason": e.verify_message or e.reason or str(e),
        }
    except ssl.SSLError as e:
        logger.warning("SSL error for %s: %s", hostname, e)
        return {
            "detail": str(e),
            "error": "ssl_error",
            "issues": [str(e)],
            "reason": e.reason or str(e),
        }
    except TimeoutError:
        logger.warning("Timed out retrieving SSL certificate for %s", hostname)
        return {
            "detail": f"Connection to {hostname}:{port} timed out",
            "error": "timeout",
            "issues": [],
        }
    except ConnectionRefusedError:
        logger.warning(
            "Connection refused retrieving SSL certificate for %s:%s", hostname, port
        )
        return {
            "detail": f"Connection to {hostname}:{port} was refused",
            "error": "connection_refused",
            "issues": [],
        }
    except OSError as e:
        logger.warning(
            "Network error retrieving SSL certificate for %s: %s", hostname, e
        )
        return {"detail": str(e), "error": "network_error", "issues": []}
