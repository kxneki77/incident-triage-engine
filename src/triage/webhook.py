"""Signed webhook: POST the incident report JSON to an endpoint the operator configured.

- The URL and secret come only from `Settings` (the environment), never from a request, so a
  caller cannot point the server at an internal address (no SSRF).
- HTTPS only (plain http is allowed for a localhost receiver, for local testing), and redirects
  are refused, so a receiver cannot bounce the request elsewhere.
- Headers: `X-Triage-Timestamp` (Unix seconds) and `X-Triage-Signature: sha256=<hex>`, an
  HMAC-SHA256 over `<timestamp>.<body>` with the shared secret. Receivers check it with
  `verify_signature`, which also rejects timestamps older than five minutes (replay).
"""

from __future__ import annotations

import hashlib
import hmac
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from email.message import Message
from typing import IO
from urllib.parse import urlsplit

from triage import __version__
from triage.config import Settings
from triage.schema import IncidentReport

SIGNATURE_HEADER = "X-Triage-Signature"
TIMESTAMP_HEADER = "X-Triage-Timestamp"
REPLAY_WINDOW_S = 300
TIMEOUT_S = 10.0
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

Transport = Callable[[urllib.request.Request], int]


@dataclass(frozen=True)
class Delivery:
    """The outcome of one webhook attempt; `detail` never contains the URL or the secret."""

    delivered: bool
    status: int | None
    detail: str


def is_allowed_url(url: str) -> bool:
    """https anywhere; plain http only for a receiver on this machine."""
    parts = urlsplit(url)
    return parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in LOCAL_HOSTS)


def sign(body: bytes, secret: str, timestamp: int) -> str:
    """The signature header value: HMAC-SHA256 over `<timestamp>.<body>`."""
    digest = hmac.new(secret.encode("utf-8"), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_signature(body: bytes, secret: str, timestamp: str, signature: str, now: float | None = None) -> bool:
    """Receiver side: True only for a matching signature with a timestamp inside the replay window."""
    if not timestamp.isdigit():
        return False
    sent = int(timestamp)
    current = time.time() if now is None else now
    if abs(current - sent) > REPLAY_WINDOW_S:
        return False
    return hmac.compare_digest(sign(body, secret, sent), signature)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: the report goes to the configured URL or nowhere."""

    def redirect_request(  # noqa: PLR0917 - signature fixed by urllib's HTTPRedirectHandler
        self, req: urllib.request.Request, fp: IO[bytes], code: int, msg: str, headers: Message, newurl: str
    ) -> None:
        """Return no new request, so urllib raises instead of following the redirect."""
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())


def _post(request: urllib.request.Request) -> int:
    """Send the request and return the HTTP status (the scheme is checked by `deliver`)."""
    # bandit B310 (URL scheme): deliver() only builds https (or localhost http) requests; no redirects.
    with _OPENER.open(request, timeout=TIMEOUT_S) as response:  # nosec B310
        status: int = response.status
    return status


def deliver(report: IncidentReport, settings: Settings, *, timestamp: int | None = None) -> Delivery:
    """POST the signed report to `settings.webhook_url`. Never raises; the outcome is returned."""
    if not settings.webhook_url or not settings.webhook_secret:
        return Delivery(delivered=False, status=None, detail="webhook not configured")
    if not is_allowed_url(settings.webhook_url):
        return Delivery(delivered=False, status=None, detail="webhook URL must use https (http only for localhost)")
    body = report.model_dump_json().encode("utf-8")
    sent_at = int(time.time()) if timestamp is None else timestamp
    # ruff S310 / bandit B310 (URL scheme): https, or http to localhost, checked above.
    request = urllib.request.Request(  # noqa: S310  # nosec B310
        settings.webhook_url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "User-Agent": f"incident-triage-engine/{__version__}",
            TIMESTAMP_HEADER: str(sent_at),
            SIGNATURE_HEADER: sign(body, settings.webhook_secret, sent_at),
        },
    )
    try:
        status = _post(request)
    except urllib.error.HTTPError as error:  # urllib raises this for every non-2xx answer, redirects included
        return Delivery(delivered=False, status=error.code, detail=f"receiver answered HTTP {error.code}")
    except OSError as error:  # URLError, timeouts and connection errors: report the type only
        return Delivery(delivered=False, status=None, detail=f"delivery failed ({type(error).__name__})")
    return Delivery(delivered=True, status=status, detail="delivered")
