"""Signed webhook: HMAC over timestamp and body, HTTPS only, no redirects, no secret in any message."""

from __future__ import annotations

import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from samples.generate import generate, scenario_by_name
from tests.conftest import RUNBOOK_DIR
from triage.config import Settings
from triage.engine import triage
from triage.schema import IncidentReport
from triage.webhook import Delivery, _post, deliver, is_allowed_url, sign, verify_signature

SECRET = "test-webhook-secret"
URL = "https://hooks.example.test/triage"
SENT_AT = 1_765_000_000
REPORT = triage(generate(scenario_by_name("oom-memory-leak")), RUNBOOK_DIR)


class _Transport:
    """Stands in for the network: records each request and answers with a status or an error."""

    def __init__(self, answer: int | OSError = 200) -> None:
        self.answer = answer
        self.requests: list[urllib.request.Request] = []

    def __call__(self, request: urllib.request.Request) -> int:
        self.requests.append(request)
        if isinstance(self.answer, OSError):
            raise self.answer
        return self.answer


def _configured(settings: Settings, url: str = URL) -> Settings:
    return replace(settings, webhook_url=url, webhook_secret=SECRET)


def _install(monkeypatch: pytest.MonkeyPatch, answer: int | OSError = 200) -> _Transport:
    transport = _Transport(answer)
    monkeypatch.setattr("triage.webhook._post", transport)
    return transport


def test_report_is_posted_with_a_verifiable_signature(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    transport = _install(monkeypatch, 204)
    assert deliver(REPORT, _configured(settings), timestamp=SENT_AT) == Delivery(True, 204, "delivered")
    request = transport.requests[0]
    body = request.data
    assert isinstance(body, bytes)
    assert (request.get_method(), request.full_url) == ("POST", URL)
    assert request.get_header("Content-type") == "application/json"
    assert IncidentReport.model_validate_json(body) == REPORT
    timestamp, signature = request.get_header("X-triage-timestamp"), request.get_header("X-triage-signature")
    assert timestamp == str(SENT_AT) and signature == sign(body, SECRET, SENT_AT)
    assert verify_signature(body, SECRET, timestamp, signature, now=SENT_AT + 10)


@pytest.mark.parametrize(
    ("body", "secret", "timestamp", "now"),
    [
        (b'{"tampered": true}', SECRET, str(SENT_AT), SENT_AT),
        (b"{}", "wrong-secret", str(SENT_AT), SENT_AT),
        (b"{}", SECRET, str(SENT_AT), SENT_AT + 301),
        (b"{}", SECRET, "not-a-time", SENT_AT),
    ],
    ids=["tampered-body", "wrong-secret", "replayed", "bad-timestamp"],
)
def test_bad_signatures_are_refused(body: bytes, secret: str, timestamp: str, now: int) -> None:
    signature = sign(b"{}", SECRET, SENT_AT)
    assert not verify_signature(body, secret, timestamp, signature, now=now)


@pytest.mark.parametrize(
    ("url", "secret", "detail"),
    [
        (None, None, "webhook not configured"),
        (URL, None, "webhook not configured"),
        ("http://hooks.example.test/triage", SECRET, "webhook URL must use https (http only for localhost)"),
        ("file:///etc/passwd", SECRET, "webhook URL must use https (http only for localhost)"),
    ],
)
def test_nothing_is_sent_without_an_https_url_and_a_secret(
    monkeypatch: pytest.MonkeyPatch, settings: Settings, url: str | None, secret: str | None, detail: str
) -> None:
    transport = _install(monkeypatch)
    delivery = deliver(REPORT, replace(settings, webhook_url=url, webhook_secret=secret))
    assert delivery == Delivery(False, None, detail) and transport.requests == []


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (urllib.error.HTTPError(URL, 500, "boom", None, None), Delivery(False, 500, "receiver answered HTTP 500")),  # type: ignore[arg-type]
        (
            urllib.error.URLError(f"no route to host with secret {SECRET}"),
            Delivery(False, None, "delivery failed (URLError)"),
        ),
        (TimeoutError("timed out"), Delivery(False, None, "delivery failed (TimeoutError)")),
    ],
)
def test_failures_are_reported_without_the_secret(
    monkeypatch: pytest.MonkeyPatch, settings: Settings, error: OSError, expected: Delivery
) -> None:
    _install(monkeypatch, error)
    delivery = deliver(REPORT, _configured(settings))
    assert delivery == expected and SECRET not in delivery.detail


class _Receiver(BaseHTTPRequestHandler):
    """A local receiver: /ok accepts, /redirect tries to bounce the report to a metadata address."""

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers["Content-Length"]))
        if self.path == "/ok":
            self.send_response(202)
        else:
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return


@pytest.fixture
def receiver() -> Iterator[str]:
    server = HTTPServer(("127.0.0.1", 0), _Receiver)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def test_transport_returns_the_status_and_refuses_redirects(receiver: str) -> None:
    """The real transport against a local server: 2xx comes back, a redirect is never followed."""
    assert _post(urllib.request.Request(f"{receiver}/ok", data=b"{}", method="POST")) == 202
    with pytest.raises(urllib.error.HTTPError) as refused:
        _post(urllib.request.Request(f"{receiver}/redirect", data=b"{}", method="POST"))
    assert refused.value.code == 302


@pytest.mark.parametrize(
    ("url", "allowed"),
    [
        ("https://hooks.example.test/triage", True),
        ("http://localhost:9000/hook", True),
        ("http://127.0.0.1:9000/hook", True),
        ("http://[::1]:9000/hook", True),
        ("http://localhost.evil.example/hook", False),
        ("http://169.254.169.254/latest/meta-data/", False),
        ("ftp://hooks.example.test/triage", False),
    ],
)
def test_only_https_or_localhost_http_is_allowed(url: str, allowed: bool) -> None:
    assert is_allowed_url(url) is allowed


def test_localhost_receiver_gets_a_real_signed_post(receiver: str, settings: Settings) -> None:
    """End to end over a socket: http is accepted for a receiver on this machine."""
    delivery = deliver(REPORT, replace(settings, webhook_url=f"{receiver}/ok", webhook_secret=SECRET))
    assert delivery == Delivery(True, 202, "delivered")
