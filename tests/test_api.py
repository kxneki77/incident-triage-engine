"""The HTTP API: same report as the engine, strict input limits, rate limiting and security headers."""

from __future__ import annotations

import asyncio
import json
import urllib.request
from collections.abc import Iterator
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient
from httpx import Response
from starlette.types import Message, Receive, Scope, Send

from samples.generate import COMMITTED_LINES
from tests.conftest import ROOT, RUNBOOK_DIR, SAMPLES_DIR
from triage.api import MAX_REQUEST_BYTES, HttpGuard, create_app
from triage.config import MAX_LOG_BYTES, Settings
from triage.engine import ReasonerError, ReasonerResult, TriageCase, triage
from triage.schema import IncidentReport
from triage.security import SECURITY_HEADERS
from triage.webhook import verify_signature

SAMPLE_NAMES = ["bad-deploy-config", "db-pool-exhaustion", "oom-memory-leak", "tls-cert-expired"]
TLS_LOG = (SAMPLES_DIR / "tls-cert-expired.log").read_text(encoding="utf-8")


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(settings)) as test_client:
        yield test_client


def _upload(client: TestClient, content: str | bytes, name: str = "app.log", **fields: str) -> Response:
    data = content.encode("utf-8") if isinstance(content, str) else content
    return client.post("/api/triage", files={"logs": (name, data, "text/plain")}, data=fields)


def _assert_secure(response: Response) -> None:
    for header, value in SECURITY_HEADERS.items():
        assert response.headers[header] == value
    assert "access-control-allow-origin" not in response.headers


def test_health_reports_offline_mode_and_versions(client: TestClient) -> None:
    response = client.get("/api/health")
    assert response.json() == {
        "status": "ok",
        "mode": "offline",
        "model": None,
        "prompt_version": "triage_v1",
        "schema_version": "1.0",
    }
    _assert_secure(response)


def test_schema_endpoint_serves_the_committed_schema(client: TestClient) -> None:
    response = client.get("/api/schema")
    assert response.headers["content-type"] == "application/schema+json"
    assert response.text == (ROOT / "schema" / "incident_report.v1.json").read_text(encoding="utf-8")


def test_samples_are_listed_and_served_as_plain_text(client: TestClient) -> None:
    assert client.get("/api/samples").json() == [{"name": name, "lines": COMMITTED_LINES} for name in SAMPLE_NAMES]
    response = client.get("/api/samples/tls-cert-expired")
    assert response.headers["content-type"] == "text/plain; charset=utf-8" and response.text == TLS_LOG
    _assert_secure(response)


@pytest.mark.parametrize("name", ["generate", "..%2F..%2Fpyproject", "nope"])
def test_only_bundled_samples_can_be_read(client: TestClient, name: str) -> None:
    assert client.get(f"/api/samples/{name}").status_code == 404
    assert client.post(f"/api/samples/{name}/triage").status_code == 404


def test_sample_triage_matches_the_engine_exactly(client: TestClient) -> None:
    response = client.post("/api/samples/tls-cert-expired/triage")
    assert response.status_code == 200
    assert response.json() == json.loads(triage(TLS_LOG, RUNBOOK_DIR).model_dump_json())
    assert "x-webhook-delivery" not in response.headers


def test_upload_with_context_changes_the_report(client: TestClient) -> None:
    response = _upload(client, TLS_LOG, environment="staging", affected_service="", change_note="cert rotated")
    report = IncidentReport.model_validate(response.json())
    assert report.incident.severity == "SEV3"
    assert report.inputs.context.affected_service is None and report.inputs.context.change_note == "cert rotated"


@pytest.mark.parametrize(
    ("content", "name", "status"),
    [
        (TLS_LOG, "app.exe", 415),
        (b"2026-12-05T02:00:00Z ERROR [a] boom\x00\x01", "app.log", 415),
        (b"\xff\xfe not utf-8", "app.log", 415),
        ("x\n" * 50_001, "app.log", 413),
        ("x" * (MAX_LOG_BYTES + 10), "app.log", 413),
    ],
    ids=["wrong-extension", "binary", "not-utf8", "too-many-lines", "over-log-limit"],
)
def test_bad_uploads_are_refused(client: TestClient, content: str | bytes, name: str, status: int) -> None:
    response = _upload(client, content, name)
    assert response.status_code == status
    _assert_secure(response)


def test_oversized_body_is_refused_before_it_is_read(client: TestClient) -> None:
    response = _upload(client, "x" * MAX_REQUEST_BYTES)
    assert response.status_code == 413 and "Request body over" in response.json()["detail"]
    _assert_secure(response)


def test_upload_without_a_length_is_refused(client: TestClient) -> None:
    response = client.post("/api/triage", content=iter([b"chunk"]))
    assert response.status_code == 411
    _assert_secure(response)


@pytest.mark.parametrize(
    "fields",
    [{"environment": "moon"}, {"window_end": "yesterday"}, {"affected_service": "x" * 81}],
    ids=["environment", "window", "service-length"],
)
def test_bad_context_is_a_422(client: TestClient, fields: dict[str, str]) -> None:
    assert _upload(client, TLS_LOG, **fields).status_code == 422


def test_missing_upload_is_a_422(client: TestClient) -> None:
    assert client.post("/api/triage", data={"environment": "prod"}).status_code == 422


def test_triage_is_rate_limited_per_client(settings: Settings) -> None:
    with TestClient(create_app(replace(settings, rate_limit_per_minute=2))) as client:
        assert [client.post("/api/samples/oom-memory-leak/triage").status_code for _ in range(2)] == [200, 200]
        refused = client.post("/api/samples/oom-memory-leak/triage")
        assert refused.status_code == 429 and refused.headers["retry-after"].isdigit()
        assert client.get("/api/health").status_code == 200  # reads are not limited


def test_no_cors_and_no_third_party_docs_page(client: TestClient) -> None:
    preflight = client.options(
        "/api/triage", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"}
    )
    assert preflight.status_code == 405 and "access-control-allow-origin" not in preflight.headers
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 200


def test_webhook_is_queued_and_signed(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[urllib.request.Request] = []
    monkeypatch.setattr("triage.webhook._post", lambda request: sent.append(request) or 200)
    hooked = replace(settings, webhook_url="https://hooks.example.test/triage", webhook_secret="s3cret")
    with TestClient(create_app(hooked)) as client:
        response = client.post("/api/samples/oom-memory-leak/triage")
    assert response.headers["x-webhook-delivery"] == "queued"
    body = sent[0].data
    assert isinstance(body, bytes) and json.loads(body) == response.json()
    timestamp, signature = sent[0].get_header("X-triage-timestamp"), sent[0].get_header("X-triage-signature")
    assert timestamp is not None and signature is not None
    assert verify_signature(body, "s3cret", timestamp, signature)


class _Unavailable:
    def decide(self, case: TriageCase) -> ReasonerResult:
        raise ReasonerError("Gemini API error 503 UNAVAILABLE (2 attempts); offline decision used")


def test_llm_mode_is_reported_and_falls_back_cleanly(settings: Settings) -> None:
    with TestClient(create_app(settings, reasoner=_Unavailable())) as client:
        assert client.get("/api/health").json()["mode"] == "llm"
        assert client.get("/api/health").json()["model"] == "gemini-test"
        report = client.post("/api/samples/db-pool-exhaustion/triage").json()
    assert report["mode"] == "offline"
    assert report["fallback_reason"].startswith("Gemini API error 503")


def test_guard_refuses_a_malformed_length() -> None:
    """Called as raw ASGI, because HTTP clients will not send a non-numeric Content-Length."""
    sent: list[Message] = []

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        raise AssertionError("the app must not be reached")

    async def receive() -> Message:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: Message) -> None:
        sent.append(message)

    scope: Scope = {"type": "http", "method": "POST", "path": "/api/triage", "headers": [(b"content-length", b"12x")]}
    asyncio.run(HttpGuard(app, 100)(scope, receive, send))
    assert sent[0]["status"] == 413
