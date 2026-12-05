"""HTTP API: upload noisy logs, get the strict JSON incident report (schema v1).

    GET  /healthz, /api/health        {"status": "ok", "mode": "llm" | "offline"}
    GET  /api/schema                  the published incident report JSON Schema
    GET  /api/samples                 the bundled sample incidents: [{"name", "title"}]
    GET  /api/samples/{name}          one sample log, as plain text
    POST /api/triage                  multipart: `logs` (file) or `log_text` (string), exactly one,
                                      plus optional `environment`, `service`, `change_note`,
                                      `window_start`, `window_end`
    POST /api/samples/{name}/triage   triage a bundled sample with the same optional fields
    GET  /                            the web page (`web/`), when that folder exists

Triage responses carry `X-Triage-Mode` and `X-Triage-Latency-Ms`. Every error body is
`{"detail": "<message>"}`: 400 bad input, 404 unknown sample, 413 too large, 415 not UTF-8
text, 429 rate limited.

Run locally: `uv run uvicorn triage.api:create_app --factory`. Behind a reverse proxy, add
`--proxy-headers --forwarded-allow-ips <the proxy's addresses>` so the rate limit keys on the real
client; the Dockerfile trusts private and loopback addresses only.

Security (each control is listed in SECURITY.md):
- request bodies over the limit are refused before or while they stream in (413);
- logs must be UTF-8 text without NUL bytes (415), within the byte and line limits (413);
- a per-client rate limit guards the triage endpoints (429 with `Retry-After`);
- every response carries security headers (CSP, nosniff, no-referrer, no-store);
- no CORS, so only the same-origin page can call the API from a browser;
- the webhook URL and secret come only from the environment, never from a request.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from http import HTTPStatus
from pathlib import Path
from typing import Annotated, Literal

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    FastAPI,
    File,
    Form,
    HTTPException,
    Request,
    Response,
    UploadFile,
)
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.telemetry import TelemetryConfig
from pydantic import BaseModel
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from triage import __version__
from triage.config import MAX_LOG_BYTES, REPO_ROOT, Settings, load_settings
from triage.engine import Reasoner, triage
from triage.ingest import IngestError
from triage.llm import gemini_reasoner
from triage.schema import (
    MAX_CHANGE_NOTE_CHARS,
    MAX_SERVICE_CHARS,
    MAX_TIMESTAMP_CHARS,
    Environment,
    IncidentReport,
    UserContext,
    export_json_schema,
)
from triage.security import SECURITY_HEADERS, RateLimiter
from triage.webhook import deliver

logger = logging.getLogger(__name__)

WEB_DIR = REPO_ROOT / "web"
MAX_REQUEST_BYTES = MAX_LOG_BYTES + 64 * 1024  # the log plus multipart framing and the context fields
LOG_SUFFIXES = frozenset({".log", ".txt", ".json", ".jsonl", ".ndjson"})
_CHUNK_BYTES = 64 * 1024
# Uploaded logs can be sensitive: FastAPI's built-in OpenTelemetry stays off, even if an exporter
# is configured in the environment, so no request data leaves the process that way.
NO_TELEMETRY: TelemetryConfig = {
    "tracing": False,
    "metrics": False,
    "logs": False,
    "operation_spans": False,
    "auto_configure": False,
}


class HttpGuard:
    """Pure ASGI middleware: cap request bodies (413) and add `SECURITY_HEADERS` to every response.

    A declared `Content-Length` over the cap is refused before anything is read. A body without
    one (chunked) is counted as it streams in and stopped once it passes the cap. Both answers are
    `{"detail": ...}` JSON with the security headers, like every other error.
    """

    def __init__(self, app: ASGIApp, max_body_bytes: int) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes
        self.detail = f"Request body over {max_body_bytes} bytes."

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        length = Headers(scope=scope).get("content-length")
        if length is not None and length.isdigit() and int(length) > self.max_body_bytes:
            refusal = JSONResponse({"detail": self.detail}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE, SECURITY_HEADERS)
            await refusal(scope, receive, send)
            return
        received = 0

        async def counted_receive() -> Message:
            """Pass each body chunk through, refusing the request once it passes `max_body_bytes`."""
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_body_bytes:
                    raise HTTPException(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, self.detail)
            return message

        async def send_with_headers(message: Message) -> None:
            """Add the security headers to the response start, then send the message on."""
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message).update(SECURITY_HEADERS)
            await send(message)

        await self.app(scope, counted_receive, send_with_headers)


class Health(BaseModel):
    """Liveness, and whether Gemini is configured."""

    status: Literal["ok"] = "ok"
    mode: Literal["llm", "offline"]


class Sample(BaseModel):
    """A bundled sample incident log."""

    name: str
    title: str


@dataclass(frozen=True)
class Runtime:
    """What every request needs, built once per app."""

    settings: Settings
    reasoner: Reasoner | None
    limiter: RateLimiter


def get_runtime(request: Request) -> Runtime:
    """The app's runtime (settings, reasoner, rate limiter)."""
    runtime: Runtime = request.app.state.runtime
    return runtime


RuntimeDep = Annotated[Runtime, Depends(get_runtime)]


def rate_limit(request: Request, runtime: RuntimeDep) -> None:
    """Refuse the request with 429 when this client is over its per-minute budget."""
    client = request.client.host if request.client else "unknown"
    wait = runtime.limiter.hit(client)
    if wait:
        raise HTTPException(
            HTTPStatus.TOO_MANY_REQUESTS, "Rate limit reached; retry later.", headers={"Retry-After": str(wait)}
        )


def context_form(
    environment: Annotated[Environment, Form()] = "prod",
    service: Annotated[str | None, Form(max_length=MAX_SERVICE_CHARS)] = None,
    change_note: Annotated[str | None, Form(max_length=MAX_CHANGE_NOTE_CHARS)] = None,
    window_start: Annotated[str | None, Form(max_length=MAX_TIMESTAMP_CHARS)] = None,
    window_end: Annotated[str | None, Form(max_length=MAX_TIMESTAMP_CHARS)] = None,
) -> UserContext:
    """Optional operator context from form fields; empty fields (as HTML forms send them) mean unset."""
    return UserContext(
        environment=environment,
        affected_service=service or None,
        change_note=change_note or None,
        window_start=window_start or None,
        window_end=window_end or None,
    )


ContextDep = Annotated[UserContext, Depends(context_form)]


def _checked_text(data: bytes) -> str:
    """Raw log bytes as text: within the byte limit (413), no NUL bytes and valid UTF-8 (415)."""
    if len(data) > MAX_LOG_BYTES:
        raise HTTPException(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, f"Logs over {MAX_LOG_BYTES} bytes.")
    if b"\x00" in data:
        raise HTTPException(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Logs must be text, not binary.")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise HTTPException(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Logs must be UTF-8 text.") from error


def read_upload(upload: UploadFile) -> str:
    """An uploaded log file, read in chunks and stopped as soon as it passes the byte limit."""
    if Path(upload.filename or "").suffix.lower() not in LOG_SUFFIXES:
        raise HTTPException(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, f"Upload a text log: {', '.join(sorted(LOG_SUFFIXES))}.")
    data = bytearray()
    while chunk := upload.file.read(_CHUNK_BYTES):
        data.extend(chunk)
        if len(data) > MAX_LOG_BYTES:
            break
    return _checked_text(bytes(data))


def log_input(
    logs: Annotated[UploadFile | None, File(description="A text log: plain, JSON lines or mixed.")] = None,
    log_text: Annotated[str | None, Form(description="The log pasted as text.")] = None,
) -> str:
    """Exactly one of `logs` (a file) or `log_text` (a string), as checked text.

    Text fields arrive already decoded by the form parser (browsers send UTF-8), so for
    `log_text` the byte and NUL checks apply; the strict UTF-8 check applies to files.
    """
    has_file = logs is not None and bool(logs.filename)
    if has_file == bool(log_text):
        raise HTTPException(HTTPStatus.BAD_REQUEST, "Send exactly one of `logs` (a file) or `log_text`.")
    if logs is not None and has_file:
        return read_upload(logs)
    return _checked_text((log_text or "").encode("utf-8"))


LogDep = Annotated[str, Depends(log_input)]


def _samples(settings: Settings) -> dict[str, tuple[Path, str]]:
    """Bundled samples by name, with their titles. A request only ever picks a key of this map."""
    index = settings.samples_dir / "index.json"
    titles: dict[str, str] = (
        {entry["name"]: entry["title"] for entry in json.loads(index.read_text(encoding="utf-8"))}
        if index.is_file()
        else {}
    )
    return {path.stem: (path, titles.get(path.stem, path.stem)) for path in sorted(settings.samples_dir.glob("*.log"))}


def _sample_text(settings: Settings, name: str) -> str:
    """The text of one bundled sample, or 404."""
    sample = _samples(settings).get(name)
    if sample is None:
        raise HTTPException(HTTPStatus.NOT_FOUND, "Unknown sample.")
    return sample[0].read_text(encoding="utf-8")


def _send_webhook(report: IncidentReport, settings: Settings) -> None:
    """Background task: deliver the signed report and log the outcome (never the URL or secret)."""
    delivery = deliver(report, settings)
    logger.info("webhook %s (HTTP %s) for %s", delivery.detail, delivery.status, report.report_id)


def _run_triage(
    runtime: Runtime, text: str, context: UserContext, background: BackgroundTasks, response: Response
) -> IncidentReport:
    """Triage the text, set the mode and latency headers, and queue the webhook when one is configured."""
    started = time.perf_counter()
    try:
        report = triage(text, runtime.settings.runbook_dir, context, runtime.reasoner)
    except IngestError as error:
        raise HTTPException(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, str(error)) from error
    except ValueError as error:  # a malformed time window
        raise HTTPException(HTTPStatus.BAD_REQUEST, str(error)) from error
    response.headers["X-Triage-Mode"] = report.mode
    response.headers["X-Triage-Latency-Ms"] = str(round((time.perf_counter() - started) * 1000))
    if runtime.settings.webhook_url:
        background.add_task(_send_webhook, report, runtime.settings)
        response.headers["X-Webhook-Delivery"] = "queued"
    return report


async def _validation_error(request: Request, error: Exception) -> JSONResponse:
    """Bad form fields are a 400 with a one-line `detail`, like every other error."""
    errors = error.errors() if isinstance(error, RequestValidationError) else []
    problems = "; ".join(f"{'.'.join(str(part) for part in item['loc'][1:])}: {item['msg']}" for item in errors)
    return JSONResponse({"detail": problems or "Invalid request."}, status_code=HTTPStatus.BAD_REQUEST)


router = APIRouter()


@router.get("/healthz")
@router.get("/api/health")  # Cloud Run reserves paths ending in "z", so the page uses this one
def healthz(runtime: RuntimeDep) -> Health:
    """Liveness, and whether Gemini is configured (`llm`) or the offline engine runs."""
    return Health(mode="llm" if runtime.reasoner is not None else "offline")


@router.get("/api/schema")
def report_schema() -> Response:
    """The published JSON Schema every report (and webhook body) validates against."""
    return Response(export_json_schema(), media_type="application/schema+json")


@router.get("/api/samples")
def list_samples(runtime: RuntimeDep) -> list[Sample]:
    """The bundled sample incidents."""
    return [Sample(name=name, title=title) for name, (_, title) in _samples(runtime.settings).items()]


@router.get("/api/samples/{name}", response_class=PlainTextResponse)
def get_sample(name: str, runtime: RuntimeDep) -> PlainTextResponse:
    """One sample log as plain text (never HTML, so log content cannot run as script)."""
    return PlainTextResponse(_sample_text(runtime.settings, name))


@router.post("/api/samples/{name}/triage", dependencies=[Depends(rate_limit)])
def triage_sample(
    name: str, runtime: RuntimeDep, context: ContextDep, background: BackgroundTasks, response: Response
) -> IncidentReport:
    """Triage a bundled sample incident."""
    return _run_triage(runtime, _sample_text(runtime.settings, name), context, background, response)


@router.post("/api/triage", dependencies=[Depends(rate_limit)])
def triage_logs(
    text: LogDep, runtime: RuntimeDep, context: ContextDep, background: BackgroundTasks, response: Response
) -> IncidentReport:
    """Triage an uploaded or pasted log with optional operator context."""
    return _run_triage(runtime, text, context, background, response)


def create_app(settings: Settings | None = None, reasoner: Reasoner | None = None, web_dir: Path = WEB_DIR) -> FastAPI:
    """Build the API. Settings come from the environment; tests pass their own settings and reasoner.

    Gemini is used when a key is configured (or a `reasoner` is given); otherwise the offline engine.
    """
    settings = settings or load_settings()
    app = FastAPI(
        title="Incident Triage Engine",
        version=__version__,
        summary="Noisy logs plus runbooks in, a strict JSON incident report with cited remediation out.",
        docs_url=None,  # the docs UI needs third-party scripts, which the CSP forbids; /openapi.json stays
        redoc_url=None,
        form_limits={"max_part_size": MAX_REQUEST_BYTES},  # `log_text` may be as large as a log file
        telemetry=NO_TELEMETRY,
    )
    app.state.runtime = Runtime(
        settings=settings,
        reasoner=reasoner if reasoner is not None else gemini_reasoner(settings),
        limiter=RateLimiter(settings.rate_limit_per_minute),
    )
    app.add_exception_handler(RequestValidationError, _validation_error)
    app.include_router(router)
    if web_dir.is_dir():
        app.mount("/", StaticFiles(directory=web_dir, html=True), name="web")
    # Not FastAPI's own `max_body_size`: it runs outside user middleware and answers in plain text
    # without the security headers, while the contract is a JSON `detail` on every error.
    app.add_middleware(HttpGuard, max_body_bytes=MAX_REQUEST_BYTES)
    return app
