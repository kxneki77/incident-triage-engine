"""Ingest: plain text, JSON lines and mixed logs; stack traces stay with their event; limits."""

from __future__ import annotations

import pytest

from triage.config import MAX_LINE_CHARS, MAX_LOG_LINES
from triage.ingest import (
    TRUNCATION_MARKER,
    IngestError,
    cap_line_length,
    check_limits,
    normalize_level,
    parse_logs,
    parse_timestamp,
)


def test_parses_plain_text_line() -> None:
    records = parse_logs("2026-12-05T02:10:05.120Z ERROR [orders-api] boom trace=abc123def\n")
    assert len(records) == 1
    record = records[0]
    assert (record.level, record.service, record.message) == ("ERROR", "orders-api", "boom trace=abc123def")
    assert record.trace_id == "abc123def"
    assert record.timestamp is not None and record.timestamp.minute == 10


def test_parses_json_line_with_alias_keys() -> None:
    line = (
        '{"timestamp":"2026-12-05T02:00:01Z","severity":"warning","app":"auth","message":"slow","traceId":"t-123456"}'
    )
    record = parse_logs(line)[0]
    assert (record.level, record.service, record.message, record.trace_id) == ("WARN", "auth", "slow", "t-123456")


def test_mixed_input_keeps_line_numbers() -> None:
    text = (
        "2026-12-05T02:00:00Z INFO [a] one\n\n"
        + '{"ts":"2026-12-05T02:00:01Z","level":"error","service":"b","msg":"two"}\n'
    )
    records = parse_logs(text)
    assert [(record.line_start, record.service) for record in records] == [(1, "a"), (3, "b")]


def test_java_stack_trace_stays_with_its_event() -> None:
    text = (
        "2026-12-05T02:00:00Z ERROR [svc] request failed\n"
        "java.lang.NullPointerException: x is null\n"
        "\tat com.shop.A.b(A.java:1)\n"
        "Caused by: java.io.IOException: closed\n"
        "\t... 3 more\n"
        "2026-12-05T02:00:01Z INFO [svc] next\n"
    )
    records = parse_logs(text)
    assert len(records) == 2
    assert len(records[0].stack) == 4
    assert (records[0].line_start, records[0].line_end) == (1, 5)


def test_python_traceback_stays_with_its_event() -> None:
    text = (
        "2026-12-05 02:00:00,123 ERROR [worker] job crashed\n"
        "Traceback (most recent call last):\n"
        '  File "job.py", line 3, in <module>\n'
        "ValueError: bad input\n"
    )
    records = parse_logs(text)
    assert len(records) == 1 and records[0].stack[-1] == "ValueError: bad input"


def test_unparseable_line_is_kept_as_unknown() -> None:
    record = parse_logs("kernel: something odd happened")[0]
    assert (record.level, record.service) == ("UNKNOWN", "unknown")


def test_json_array_is_not_an_event() -> None:
    assert parse_logs("[1, 2]")[0].level == "UNKNOWN"


def test_json_with_embedded_stack() -> None:
    line = '{"ts":"2026-12-05T02:00:01Z","level":"error","service":"b","msg":"x","stack":"E: y\\n  at z"}'
    assert parse_logs(line)[0].stack == ["E: y", "  at z"]


@pytest.mark.parametrize(
    ("raw", "level"), [("warning", "WARN"), ("CRIT", "FATAL"), ("err", "ERROR"), ("weird", "UNKNOWN")]
)
def test_normalize_level(raw: str, level: str) -> None:
    assert normalize_level(raw) == level


def test_parse_timestamp_handles_bad_values() -> None:
    assert parse_timestamp(None) is None
    assert parse_timestamp("not a time") is None
    assert parse_timestamp("2026-12-05T02:00:00Z") is not None


def test_line_limit_is_enforced() -> None:
    assert check_limits("x\n" * MAX_LOG_LINES) == MAX_LOG_LINES
    with pytest.raises(IngestError, match="lines"):
        check_limits("x\n" * (MAX_LOG_LINES + 1))


def test_byte_limit_is_enforced() -> None:
    with pytest.raises(IngestError, match="bytes"):
        check_limits("x" * (5 * 1024 * 1024 + 1))


def test_long_lines_are_cut_marked_and_counted() -> None:
    long_line = "2026-12-05T02:00:00Z ERROR [api] " + "x" * (MAX_LINE_CHARS * 2)
    text = f"first\r\n{long_line}\nlast\n"
    capped, cut = cap_line_length(text)
    assert cut == 1
    lines = capped.splitlines()
    assert lines[0] == "first" and lines[2] == "last"
    assert lines[1].endswith(TRUNCATION_MARKER) and len(lines[1]) == MAX_LINE_CHARS + len(TRUNCATION_MARKER)
    assert capped.startswith("first\r\n")
    assert [record.line_start for record in parse_logs(capped)] == [1, 2, 3]


def test_short_input_is_returned_unchanged() -> None:
    text = "a\n" + "b" * MAX_LINE_CHARS
    assert cap_line_length(text) == (text, 0)


@pytest.mark.parametrize(
    ("line", "level", "service", "message"),
    [
        (
            'ts=2026-12-05T02:10:05Z level=error service=orders-api msg="db pool exhausted" err="connection refused"',
            "ERROR",
            "orders-api",
            "db pool exhausted err=connection refused",
        ),
        (
            "Dec  5 02:10:05 web-1 orders-api[4242]: ERROR connection refused",
            "ERROR",
            "orders-api",
            "connection refused",
        ),
        (
            "E1205 02:10:05.123456    1234 reconciler.go:182] failed to sync pod web-1",
            "ERROR",
            "reconciler",
            "failed to sync pod web-1",
        ),
        ("[ERROR] payment gateway timed out", "ERROR", "unknown", "payment gateway timed out"),
        ("ERROR: disk write failed", "ERROR", "unknown", "disk write failed"),
        ("2026/12/05 02:10:05 [crit] 12#0: upstream failed", "FATAL", "unknown", "12#0: upstream failed"),
    ],
    ids=["logfmt", "syslog", "klog", "bracket-level", "colon-level", "nginx"],
)
def test_fallback_parser_reads_level_and_service(line: str, level: str, service: str, message: str) -> None:
    (record,) = parse_logs(line)
    assert (record.level, record.service, record.message) == (level, service, message)


def test_logfmt_timestamp_and_unknown_lines() -> None:
    first, second = parse_logs("time=2026-12-05T02:10:05Z lvl=warn msg=slow\njust words, error-free")
    assert (first.level, first.ts_text, first.timestamp is not None) == ("WARN", "2026-12-05T02:10:05Z", True)
    assert (second.level, second.service) == ("UNKNOWN", "unknown")
