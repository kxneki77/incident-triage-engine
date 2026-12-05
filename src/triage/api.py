"""HTTP API: upload noisy logs, get the strict JSON incident report (schema v1).

    GET  /api/health                  mode (llm or offline), model, prompt and schema versions
    GET  /api/schema                  the published incident report JSON Schema
    GET  /api/samples                 the bundled sample incidents
    GET  /api/samples/{name}          one sample log, as plain text
    POST /api/samples/{name}/triage   triage a bundled sample (optional context fields)
    POST /api/triage                  multipart upload: a `logs` file plus optional context fields

Run: `uv run uvicorn triage.api:create_app --factory --proxy-headers`

Security (the controls live in `security.py` and `webhook.py`):
- bodies over the limit are refused from `Content-Length` before they are read (413), and
  uploads without a length are refused (411);
- uploads must be UTF-8 text with a log-like file extension (415);
- a per-client rate limit guards the triage endpoints (429 with `Retry-After`);
- every response carries security headers (CSP, nosniff, no-referrer, no-store);
- no CORS, so only the same-origin page can call the API from a browser;
- the webhook URL and secret come only from the environment, never from a request.
"""

from __future__ import annotations

import logging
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
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.telemetry import TelemetryConfig
from pydantic import BaseModel
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from triage import __version__
from triage.config import MAX_LOG_BYTES, Settings, load_settings
from triage.engine import Reasoner, triage
from triage.ingest import IngestError
from triage.llm import PROMPT_VERSION, gemini_reasoner
from triage.schema import SCHEMA_VERSION, Environment, IncidentReport, UserContext, export_json_schema
from triage.security import SECURITY_HEADERS, RateLimiter
from triage.webhook import deliver

logger = logging.getLogger(__name__)

MAX_REQUEST_BYTES = MAX_LOG_BYTES + 64 * 1024  # the log plus multipart framing and the context fields
LOG_SUFFIXES = frozenset({".log", ".txt", ".json", ".jsonl", ".ndjson"})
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
    """Pure ASGI middleware: refuse bodies that are too large or of unknown size, add security headers."""

    def __init__(self, app: ASGIApp, max_body_bytes: int) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        length = headers.get("content-length")
        if "transfer-encoding" in headers:
            refusal: JSONResponse | None = _refuse(HTTPStatus.LENGTH_REQUIRED, "Send a Content-Length header.")
        elif length is not None and (not length.isdigit() or int(length) > self.max_body_bytes):
            refusal = _refuse(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, f"Request body over {self.max_body_bytes} bytes.")
        else:
            refusal = None
        if refusal is not None:
            await refusal(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message).update(SECURITY_HEADERS)
            await send(message)

        await self.app(scope, receive, send_with_headers)


def _refuse(status: HTTPStatus, detail: str) -> JSONResponse:
    """An error response sent by the guard itself, with the same security headers."""
    return JSONResponse({"detail": detail}, status_code=status, headers=SECURITY_HEADERS)


class Health(BaseModel):
    """Service status: whether Gemini is configured, and the contract versions in use."""

    status: Literal["ok"] = "ok"
    mode: Literal["llm", "offline"]
    model: str | None
    prompt_version: str
    schema_version: str


class Sample(BaseModel):
    """A bundled sample incident log."""

    name: str
    lines: int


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
            HTTPStatus.TOO_MANY_REQUESTS, "Rate limit reached; retry later.", {"Retry-After": str(wait)}
        )


def context_form(
    environment: Annotated[Environment, Form()] = "prod",
    affected_service: Annotated[str | None, Form(max_length=80)] = None,
    change_note: Annotated[str | None, Form(max_length=500)] = None,
    window_start: Annotated[str | None, Form(max_length=40)] = None,
    window_end: Annotated[str | None, Form(max_length=40)] = None,
) -> UserContext:
    """Optional operator context from form fields; empty fields (as HTML forms send them) mean unset."""
    return UserContext(
        environment=environment,
        affected_service=affected_service or None,
        change_note=change_note or None,
        window_start=window_start or None,
        window_end=window_end or None,
    )


ContextDep = Annotated[UserContext, Depends(context_form)]


def read_upload(upload: UploadFile) -> str:
    """The uploaded log as text: a log-like extension, at most the size limit, UTF-8 without NUL bytes."""
    if Path(upload.filename or "").suffix.lower() not in LOG_SUFFIXES:
        raise HTTPException(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, f"Upload a text log: {', '.join(sorted(LOG_SUFFIXES))}.")
    data = upload.file.read(MAX_LOG_BYTES + 1)
    if len(data) > MAX_LOG_BYTES:
        raise HTTPException(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, f"Logs over {MAX_LOG_BYTES} bytes.")
    if b"\x00" in data:
        raise HTTPException(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Logs must be text, not binary.")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise HTTPException(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Logs must be UTF-8 text.") from error


def _sample_paths(settings: Settings) -> dict[str, Path]:
    """Bundled samples by name. Requests can only name one of these, so no path is built from input."""
    return {path.stem: path for path in sorted(settings.samples_dir.glob("*.log"))}


def _sample_text(settings: Settings, name: str) -> str:
    """The text of one bundled sample, or 404."""
    path = _sample_paths(settings).get(name)
    if path is None:
        raise HTTPException(HTTPStatus.NOT_FOUND, "Unknown sample.")
    return path.read_text(encoding="utf-8")


def _send_webhook(report: IncidentReport, settings: Settings) -> None:
    """Background task: deliver the signed report and log the outcome (never the URL or secret)."""
    delivery = deliver(report, settings)
    logger.info("webhook %s (HTTP %s) for %s", delivery.detail, delivery.status, report.report_id)


def _run_triage(
    runtime: Runtime, text: str, context: UserContext, background: BackgroundTasks, response: Response
) -> IncidentReport:
    """Triage the text; map input errors to HTTP codes; queue the webhook when one is configured."""
    try:
        report = triage(text, runtime.settings.runbook_dir, context, runtime.reasoner)
    except IngestError as error:
        raise HTTPException(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, str(error)) from error
    except ValueError as error:  # a malformed time window
        raise HTTPException(HTTPStatus.UNPROCESSABLE_ENTITY, str(error)) from error
    if runtime.settings.webhook_url:
        background.add_task(_send_webhook, report, runtime.settings)
        response.headers["X-Webhook-Delivery"] = "queued"
    return report


router = APIRouter(prefix="/api")


@router.get("/health")
def health(runtime: RuntimeDep) -> Health:
    """Whether Gemini is configured, and the prompt and schema versions in use."""
    llm = runtime.reasoner is not None
    return Health(
        mode="llm" if llm else "offline",
        model=runtime.settings.gemini_model if llm else None,
        prompt_version=PROMPT_VERSION,
        schema_version=SCHEMA_VERSION,
    )


@router.get("/schema")
def report_schema() -> Response:
    """The published JSON Schema every report (and webhook body) validates against."""
    return Response(export_json_schema(), media_type="application/schema+json")


@router.get("/samples")
def list_samples(runtime: RuntimeDep) -> list[Sample]:
    """The bundled sample incidents."""
    return [
        Sample(name=name, lines=len(path.read_text(encoding="utf-8").splitlines()))
        for name, path in _sample_paths(runtime.settings).items()
    ]


@router.get("/samples/{name}", response_class=PlainTextResponse)
def get_sample(name: str, runtime: RuntimeDep) -> PlainTextResponse:
    """One sample log as plain text (never HTML, so log content cannot run as script)."""
    return PlainTextResponse(_sample_text(runtime.settings, name))


@router.post("/samples/{name}/triage", dependencies=[Depends(rate_limit)])
def triage_sample(
    name: str, runtime: RuntimeDep, context: ContextDep, background: BackgroundTasks, response: Response
) -> IncidentReport:
    """Triage a bundled sample incident."""
    return _run_triage(runtime, _sample_text(runtime.settings, name), context, background, response)


@router.post("/triage", dependencies=[Depends(rate_limit)])
def triage_upload(
    logs: Annotated[UploadFile, File(description="A text log: plain, JSON lines or mixed.")],
    runtime: RuntimeDep,
    context: ContextDep,
    background: BackgroundTasks,
    response: Response,
) -> IncidentReport:
    """Triage an uploaded log file with optional operator context."""
    return _run_triage(runtime, read_upload(logs), context, background, response)


def create_app(settings: Settings | None = None, reasoner: Reasoner | None = None) -> FastAPI:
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
        telemetry=NO_TELEMETRY,
    )
    app.state.runtime = Runtime(
        settings=settings,
        reasoner=reasoner if reasoner is not None else gemini_reasoner(settings),
        limiter=RateLimiter(settings.rate_limit_per_minute),
    )
    app.include_router(router)
    app.add_middleware(HttpGuard, max_body_bytes=MAX_REQUEST_BYTES)
    return app
