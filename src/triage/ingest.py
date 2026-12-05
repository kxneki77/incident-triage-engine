"""Ingest raw logs: plain text, JSON lines, or a mix of both, in one pass.

Each log event becomes a `LogRecord` with its line numbers, timestamp, level, service,
trace ID and message. Multi-line stack traces (Java, Python, Go) stay attached to the
event that raised them instead of being scattered as separate lines.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime

from triage.config import MAX_LINE_CHARS, MAX_LOG_BYTES, MAX_LOG_LINES
from triage.schema import Level


class IngestError(ValueError):
    """Raised when input breaks the size or line limits."""


@dataclass
class LogRecord:
    """One log event, possibly spanning several lines (for example a stack trace)."""

    line_start: int
    timestamp: datetime | None
    ts_text: str | None
    level: Level
    service: str
    message: str
    trace_id: str | None = None
    stack: list[str] = field(default_factory=list)
    line_end: int = 0

    def __post_init__(self) -> None:
        self.line_end = max(self.line_end, self.line_start)


_TEXT_LINE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<level>[A-Za-z]+)\s+"
    r"(?:\[(?P<service>[\w./-]+)\]\s*)?"
    r"(?P<msg>.*)$"
)
_TRACE_ID = re.compile(r"(?i)\b(?:trace(?:_id|id)?|request_id|req_id|correlation_id)[=:]\s*\"?([\w-]{6,})")
_CONTINUATION = re.compile(
    r"^(\s+\S|Caused by:|Traceback \(most recent call last\)|goroutine \d+|"
    r"[\w.$]+(Exception|Error)(:|$)|\.\.\. \d+ more)"
)
_LEVELS: dict[str, Level] = {
    "trace": "DEBUG",
    "debug": "DEBUG",
    "info": "INFO",
    "notice": "INFO",
    "warn": "WARN",
    "warning": "WARN",
    "error": "ERROR",
    "err": "ERROR",
    "severe": "ERROR",
    "critical": "FATAL",
    "crit": "FATAL",
    "fatal": "FATAL",
    "panic": "FATAL",
    "emerg": "FATAL",
}


def normalize_level(raw: str) -> Level:
    """Map any common level spelling (warn, WARNING, crit, ...) to the report's levels."""
    return _LEVELS.get(raw.strip().lower(), "UNKNOWN")


def parse_timestamp(text: str | None) -> datetime | None:
    """Parse an ISO-8601-like timestamp; return None when it cannot be read."""
    if not text:
        return None
    cleaned = text.strip().replace(",", ".").replace(" ", "T", 1)
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(cleaned)
    except ValueError:
        return None


def _first(mapping: dict[str, object], *keys: str) -> str | None:
    """Return the first present key's value as a string."""
    for key in keys:
        value = mapping.get(key)
        if value is not None and value != "":
            return str(value)
    return None


def _parse_json_line(line: str, line_no: int) -> LogRecord | None:
    """Parse one JSON-lines event; return None when the line is not a JSON object."""
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    ts_text = _first(data, "ts", "timestamp", "time", "@timestamp")
    message = _first(data, "msg", "message", "event", "log") or ""
    stack_raw = _first(data, "stack", "stack_trace", "exception", "traceback")
    return LogRecord(
        line_start=line_no,
        timestamp=parse_timestamp(ts_text),
        ts_text=ts_text,
        level=normalize_level(_first(data, "level", "severity", "lvl") or ""),
        service=_first(data, "service", "app", "logger", "component") or "unknown",
        message=message,
        trace_id=_first(data, "trace_id", "traceId", "request_id", "correlation_id"),
        stack=stack_raw.splitlines() if stack_raw else [],
    )


def _parse_text_line(line: str, line_no: int) -> LogRecord | None:
    """Parse one `timestamp LEVEL [service] message` line; return None if it does not match."""
    match = _TEXT_LINE.match(line)
    if not match:
        return None
    message = match.group("msg")
    trace = _TRACE_ID.search(message)
    return LogRecord(
        line_start=line_no,
        timestamp=parse_timestamp(match.group("ts")),
        ts_text=match.group("ts"),
        level=normalize_level(match.group("level")),
        service=match.group("service") or "unknown",
        message=message,
        trace_id=trace.group(1) if trace else None,
    )


def as_utc(moment: datetime | None) -> datetime | None:
    """Make a timestamp comparable: naive times are read as UTC, aware ones converted to UTC."""
    if moment is None:
        return None
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment.astimezone(UTC)


def check_limits(text: str) -> int:
    """Return the line count of `text`; raise `IngestError` above `MAX_LOG_BYTES` or `MAX_LOG_LINES`."""
    if len(text.encode("utf-8")) > MAX_LOG_BYTES:
        raise IngestError(f"log input exceeds {MAX_LOG_BYTES} bytes")
    line_count = len(text.splitlines())
    if line_count > MAX_LOG_LINES:
        raise IngestError(f"log input exceeds {MAX_LOG_LINES} lines")
    return line_count


TRUNCATION_MARKER = " [line truncated]"


def cap_line_length(text: str, limit: int = MAX_LINE_CHARS) -> tuple[str, int]:
    """Cut every line longer than `limit` characters and mark the cut; return the text and the count cut.

    A single huge line (a dumped payload, or hostile input) cannot then dominate parsing, noise
    templates or the prompt. Line numbers are unchanged, so evidence still points at the right line.
    """
    if len(text) <= limit:
        return text, 0
    lines = text.splitlines(keepends=True)
    cut = 0
    for index, line in enumerate(lines):
        if len(line) > limit:
            content = line.splitlines()[0]
            if len(content) > limit:
                lines[index] = content[:limit] + TRUNCATION_MARKER + line[len(content) :]
                cut += 1
    return ("".join(lines), cut) if cut else (text, 0)


def parse_logs(text: str) -> list[LogRecord]:
    """Parse a log dump into records, keeping stack-trace lines with their event.

    Raises `IngestError` when the input exceeds `MAX_LOG_BYTES` or `MAX_LOG_LINES`.
    """
    check_limits(text)
    lines = text.splitlines()

    records: list[LogRecord] = []
    for line_no, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        stripped = line.lstrip()
        record = _parse_json_line(stripped, line_no) if stripped.startswith("{") else None
        if record is None:
            record = _parse_text_line(line, line_no)
        if record is None and records and _CONTINUATION.match(line):
            records[-1].stack.append(line.rstrip())
            records[-1].line_end = line_no
            continue
        if record is None:
            record = LogRecord(line_no, None, None, "UNKNOWN", "unknown", line.strip())
        records.append(record)
    return records
