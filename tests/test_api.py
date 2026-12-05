"""The HTTP API: same report as the engine, strict input limits, rate limiting and security headers."""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from httpx2 import Response

from tests.conftest import ROOT, RUNBOOK_DIR, SAMPLES_DIR
from triage.api import MAX_REQUEST_BYTES, create_app
from triage.config import MAX_LOG_BYTES, Settings
from triage.engine import ReasonerError, ReasonerResult, TriageCase, triage
from triage.schema import IncidentReport
from triage.security import SECURITY_HEADERS
from triage.webhook import verify_signature

TLS_LOG = (SAMPLES_DIR / "tls-cert-expired.log").read_text(encoding="utf-8")


@pytest.fixture
def client(settings: Settings, tmp_path: Path) -> Iterator[TestClient]:
    with TestClient(create_app(settings, web_dir=tmp_path / "no-web")) as test_client:
        yield test_client


def _upload(client: TestClient, content: str | bytes, name: str = "app.log", **fields: str) -> Response:
    data = content.encode("utf-8") if isinstance(content, str) else content
    return client.post("/api/triage", files={"logs": (name, data, "text/plain")}, data=fields)


def _paste(client: TestClient, text: str, **fields: str) -> Response:
    return client.post("/api/triage", files={"log_text": (None, text)}, data=fields)


def _assert_secure(response: Response) -> None:
    for header, value in SECURITY_HEADERS.items():
        assert response.headers[header] == value
    assert "access-control-allow-origin" not in response.headers


def _assert_error(response: Response, status: int) -> None:
    assert response.status_code == status
    assert isinstance(response.json()["detail"], str)
    _assert_secure(response)


@pytest.mark.parametrize("path", ["/healthz", "/api/health"])
def test_health_reports_the_mode(client: TestClient, path: str) -> None:
    response = client.get(path)
    assert response.json() == {"status": "ok", "mode": "offline"}
    _assert_secure(response)


def test_schema_endpoint_serves_the_committed_schema(client: TestClient) -> None:
    response = client.get("/api/schema")
    assert response.headers["content-type"] == "application/schema+json"
    assert response.text == (ROOT / "schema" / "incident_report.v1.json").read_text(encoding="utf-8")


def test_samples_are_listed_with_titles_and_served_as_plain_text(client: TestClient) -> None:
    index = json.loads((SAMPLES_DIR / "index.json").read_text(encoding="utf-8"))
    assert client.get("/api/samples").json() == index
    assert {entry["name"] for entry in index} == {path.stem for path in SAMPLES_DIR.glob("*.log")}
    response = client.get("/api/samples/tls-cert-expired")
    assert response.headers["content-type"] == "text/plain; charset=utf-8" and response.text == TLS_LOG
    _assert_secure(response)


def test_sample_without_an_index_entry_is_titled_by_name(settings: Settings, tmp_path: Path) -> None:
    (tmp_path / "disk-full.log").write_text("2026-12-05T02:00:00Z ERROR [db] disk full\n", encoding="utf-8")
    with TestClient(create_app(replace(settings, samples_dir=tmp_path))) as client:
        assert client.get("/api/samples").json() == [{"name": "disk-full", "title": "disk-full"}]


@pytest.mark.parametrize("name", ["generate", "index", "..%2F..%2Fpyproject", "nope"])
def test_only_bundled_samples_can_be_read(client: TestClient, name: str) -> None:
    _assert_error(client.get(f"/api/samples/{name}"), 404)
    _assert_error(client.post(f"/api/samples/{name}/triage"), 404)


def test_sample_triage_matches_the_engine_exactly(client: TestClient) -> None:
    response = client.post("/api/samples/tls-cert-expired/triage")
    assert response.status_code == 200
    assert response.json() == json.loads(triage(TLS_LOG, RUNBOOK_DIR).model_dump_json())
    assert response.headers["x-triage-mode"] == "offline"
    assert response.headers["x-triage-latency-ms"].isdigit()
    assert "x-webhook-delivery" not in response.headers


def test_uploaded_file_and_pasted_text_give_the_same_report(client: TestClient) -> None:
    uploaded = _upload(client, TLS_LOG, environment="staging", service="", change_note="cert rotated")
    pasted = _paste(client, TLS_LOG, environment="staging", change_note="cert rotated")
    assert uploaded.status_code == pasted.status_code == 200
    assert uploaded.json() == pasted.json()
    report = IncidentReport.model_validate(uploaded.json())
    assert report.incident.severity == "SEV3"
    assert report.inputs.context.affected_service is None and report.inputs.context.change_note == "cert rotated"
    assert _paste(client, TLS_LOG, service="checkout-web").json()["inputs"]["context"]["affected_service"] == (
        "checkout-web"
    )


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
    _assert_error(_upload(client, content, name), status)


@pytest.mark.parametrize(
    ("text", "status"),
    [("2026-12-05T02:00:00Z ERROR [a] boom\x00", 415), ("x" * (MAX_LOG_BYTES + 10), 413)],
    ids=["nul-byte", "over-log-limit"],
)
def test_bad_pasted_text_is_refused(client: TestClient, text: str, status: int) -> None:
    _assert_error(_paste(client, text), status)


def test_exactly_one_log_input_is_required(client: TestClient) -> None:
    neither = client.post("/api/triage", data={"environment": "prod"})
    both = client.post(
        "/api/triage", files={"logs": ("app.log", TLS_LOG.encode(), "text/plain"), "log_text": (None, TLS_LOG)}
    )
    for response in (neither, both):
        _assert_error(response, 400)
        assert "exactly one" in response.json()["detail"]


def test_oversized_body_is_refused(client: TestClient) -> None:
    response = _upload(client, "x" * MAX_REQUEST_BYTES)
    _assert_error(response, 413)


def test_oversized_chunked_body_is_refused_while_streaming(client: TestClient) -> None:
    chunk = b"x" * (1024 * 1024)
    response = client.post(
        "/api/triage", content=iter([chunk] * 6), headers={"content-type": "multipart/form-data; boundary=b"}
    )
    _assert_error(response, 413)


@pytest.mark.parametrize(
    "fields",
    [{"environment": "moon"}, {"window_end": "yesterday"}, {"service": "x" * 81}],
    ids=["environment", "window", "service-length"],
)
def test_bad_context_is_a_400_with_a_message(client: TestClient, fields: dict[str, str]) -> None:
    response = _upload(client, TLS_LOG, **fields)
    _assert_error(response, 400)
    assert next(iter(fields)) in response.json()["detail"] or "window" in response.json()["detail"]


def test_triage_is_rate_limited_per_client(settings: Settings) -> None:
    with TestClient(create_app(replace(settings, rate_limit_per_minute=2))) as client:
        assert [client.post("/api/samples/oom-memory-leak/triage").status_code for _ in range(2)] == [200, 200]
        refused = client.post("/api/triage", files={"log_text": (None, TLS_LOG)})
        _assert_error(refused, 429)
        assert refused.headers["retry-after"].isdigit()
        assert client.get("/healthz").status_code == 200  # reads are not limited


def test_no_cors_and_no_third_party_docs_page(client: TestClient) -> None:
    preflight = client.options(
        "/api/triage", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"}
    )
    assert preflight.status_code == 405 and "access-control-allow-origin" not in preflight.headers
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 200


def test_web_page_is_served_when_the_folder_exists(settings: Settings, tmp_path: Path) -> None:
    (tmp_path / "index.html").write_text("<!doctype html><title>Triage</title>", encoding="utf-8")
    with TestClient(create_app(settings, web_dir=tmp_path)) as client:
        page = client.get("/")
        assert page.status_code == 200 and "<title>Triage</title>" in page.text
        _assert_secure(page)
        assert client.get("/healthz").json()["status"] == "ok"  # routes still win over the mount


def test_no_page_without_the_folder(client: TestClient) -> None:
    assert client.get("/").status_code == 404


def test_webhook_is_queued_and_signed(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[urllib.request.Request] = []

    def record(request: urllib.request.Request) -> int:
        sent.append(request)
        return 200

    monkeypatch.setattr("triage.webhook._post", record)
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
        assert client.get("/healthz").json() == {"status": "ok", "mode": "llm"}
        response = client.post("/api/samples/db-pool-exhaustion/triage")
    assert response.headers["x-triage-mode"] == "offline"
    assert response.json()["fallback_reason"].startswith("Gemini API error 503")
