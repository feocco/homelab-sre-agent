"""Allowlisted fetch for short-lived diagnostic object URLs."""

from __future__ import annotations

import ipaddress
import re
import urllib.error
import urllib.request
from urllib.parse import parse_qs, urlsplit

DIAGNOSTIC_BUCKET = "feocco-homelab-sre-diagnostics-010746654656"
DIAGNOSTIC_REGION = "us-east-1"
MAX_DIAGNOSTIC_BYTES = 1_000_000

_BLOCKED_HOSTS = frozenset({"localhost", "metadata", "metadata.google.internal"})
_URL = re.compile(r"https://[^\s<>\"']+")
_SIGNATURE_PARAMS = frozenset({"x-amz-signature", "x-amz-credential", "awsaccesskeyid", "signature"})


class DiagnosticUrlRejected(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class DiagnosticFetchError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def allowed_diagnostic_hosts(
    bucket: str = DIAGNOSTIC_BUCKET,
    region: str = DIAGNOSTIC_REGION,
) -> frozenset[str]:
    """Virtual-hosted names for the known diagnostics bucket.

    The dispatch payload does not choose this list. Path-style S3 endpoints are
    omitted because their host is shared by every bucket.
    """

    return frozenset(
        {
            f"{bucket}.s3.amazonaws.com",
            f"{bucket}.s3.{region}.amazonaws.com",
        }
    )


def validate_diagnostic_url(url: str, allowed_hosts: frozenset[str] | None = None) -> str:
    hosts = allowed_diagnostic_hosts() if allowed_hosts is None else allowed_hosts
    if not isinstance(url, str) or not url or url != url.strip():
        raise DiagnosticUrlRejected("missing diagnostic URL")
    if any(ord(char) < 33 or ord(char) == 127 or char in "\\@" for char in url):
        raise DiagnosticUrlRejected("diagnostic URL contains unsupported characters")
    parts = urlsplit(url)
    if parts.scheme.lower() != "https":
        raise DiagnosticUrlRejected("diagnostic URL scheme is not https")
    if parts.username is not None or parts.password is not None:
        raise DiagnosticUrlRejected("diagnostic URL must not include user info")
    if parts.port not in (None, 443):
        raise DiagnosticUrlRejected("diagnostic URL port is not allowed")
    if parts.fragment:
        raise DiagnosticUrlRejected("diagnostic URL must not include a fragment")
    hostname = parts.hostname
    if not hostname:
        raise DiagnosticUrlRejected("diagnostic URL is missing a host")
    host = hostname.lower().rstrip(".")
    try:
        normalized = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise DiagnosticUrlRejected("diagnostic URL host is not allowlisted") from exc
    if normalized != host or _host_is_blocked(host) or host not in hosts:
        raise DiagnosticUrlRejected("diagnostic URL host is not allowlisted")
    return url


def fetch_diagnostic_text(
    url: str,
    *,
    opener=None,
    max_bytes: int = MAX_DIAGNOSTIC_BYTES,
    timeout: float = 30.0,
    allowed_hosts: frozenset[str] | None = None,
) -> str:
    validate_diagnostic_url(url, allowed_hosts)
    open_url = opener or _default_open
    try:
        status, body = open_url(url, timeout)
    except DiagnosticFetchError:
        raise
    except Exception:
        raise DiagnosticFetchError("diagnostic fetch failed") from None
    if not isinstance(status, int) or not isinstance(body, (bytes, bytearray)):
        raise DiagnosticFetchError("diagnostic fetch failed")
    if 300 <= status < 400:
        raise DiagnosticFetchError("redirects are not allowed")
    if status != 200:
        raise DiagnosticFetchError("diagnostic fetch failed")
    if len(body) > max_bytes:
        raise DiagnosticFetchError("diagnostic response is too large")
    try:
        return bytes(body).decode("utf-8")
    except UnicodeError:
        raise DiagnosticFetchError("diagnostic response is not utf-8") from None


def diagnostic_context(url: str, *, fetch=fetch_diagnostic_text) -> str:
    if not url:
        return (
            "No diagnostic URL was provided. Continue with GitHub issue context "
            "and state whether the missing diagnostic data blocks the investigation."
        )
    try:
        body = fetch(url)
    except DiagnosticUrlRejected as exc:
        return (
            f"Diagnostic URL rejected: {exc.reason}. Continue with GitHub issue context "
            "and state whether the missing diagnostic data blocks the investigation."
        )
    except DiagnosticFetchError as exc:
        return (
            f"Diagnostic fetch failed: {exc.reason}. The S3 object may be expired or unavailable. "
            "Continue with GitHub issue context and state whether the missing diagnostic "
            "data blocks the investigation."
        )
    return "## Diagnostic Summary\n\n" + body


def redact_presigned_urls(text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        keys = {key.lower() for key in parse_qs(urlsplit(match.group(0)).query)}
        if keys & _SIGNATURE_PARAMS:
            return "[redacted-presigned-url]"
        return match.group(0)

    return _URL.sub(replace, text)


def reject_redirect(target: str) -> None:
    """Drop the redirect target so a bearer URL cannot enter the error text."""

    raise DiagnosticFetchError("redirects are not allowed")


class RejectRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        reject_redirect(str(newurl))


def _host_is_blocked(host: str) -> bool:
    if host in _BLOCKED_HOSTS or host.endswith(".localhost") or host.endswith(".local"):
        return True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _default_open(url: str, timeout: float) -> tuple[int, bytes]:
    opener = urllib.request.build_opener(RejectRedirects)
    request = urllib.request.Request(url, method="GET")
    try:
        with opener.open(request, timeout=timeout) as response:
            status = int(getattr(response, "status", 200))
            body = response.read(MAX_DIAGNOSTIC_BYTES + 1)
            return status, body
    except DiagnosticFetchError:
        raise
    except urllib.error.HTTPError as exc:
        if 300 <= int(exc.code) < 400:
            raise DiagnosticFetchError("redirects are not allowed") from None
        raise DiagnosticFetchError("diagnostic fetch failed") from None
    except Exception:
        raise DiagnosticFetchError("diagnostic fetch failed") from None
