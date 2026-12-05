"""User context rules: stated severity rules, approval gates, escalation and the time window."""

from __future__ import annotations

import pytest

from triage.context import (
    apply_context,
    apply_time_window,
    assess_severity,
    build_escalation,
    incident_status,
)
from triage.ingest import parse_logs
from triage.noise import Cluster, cluster_records
from triage.schema import ChecklistItem, Citation, Retrieval, UserContext


def _chain(*lines: str) -> list[Cluster]:
    return cluster_records(parse_logs("".join(f"{line}\n" for line in lines)))


def _item(step_id: str, destructive: bool) -> ChecklistItem:
    citation = Citation(file="runbooks/x.md", section="Remediate", line_start=1, line_end=2, sha256="0" * 64)
    return ChecklistItem(
        order=0,
        step_id=step_id,
        action="a",
        command="c",
        citation=citation,
        destructive=destructive,
        requires_approval=False,
        rationale="r",
        retrieval=Retrieval(score=1.0, matched_terms=[]),
    )


def test_severity_rules() -> None:
    one = _chain("2026-12-05T02:00:00Z ERROR [a] boom")
    fatal = _chain("2026-12-05T02:00:00Z FATAL [a] boom")
    three = _chain(*(f"2026-12-05T02:00:00Z ERROR [{name}] boom" for name in ("a", "b", "c")))
    many = _chain(*(f"2026-12-05T02:00:{second:02d}Z ERROR [a] boom" for second in range(50)))
    assert assess_severity([], UserContext())[0] == "SEV4"
    assert assess_severity(fatal, UserContext(environment="staging")) == (
        "SEV3",
        "SEV3: environment is staging, not prod",
    )
    assert assess_severity(fatal, UserContext())[0] == "SEV1"
    assert assess_severity(three, UserContext())[1].startswith("SEV1: prod and 3 services")
    assert assess_severity(many, UserContext())[1].startswith("SEV1: prod and 50 error events")
    assert assess_severity(one, UserContext())[0] == "SEV2"


def test_destructive_steps_need_approval_only_in_prod() -> None:
    items = [_item("x#diagnose-1", False), _item("x#remediate-1", True)]
    prod = apply_context(items, UserContext(environment="prod"))
    staging = apply_context(items, UserContext(environment="staging"))
    assert [item.requires_approval for item in prod] == [False, True]
    assert [item.requires_approval for item in staging] == [False, False]
    assert [item.order for item in prod] == [1, 2]
    assert [item.step_id for item in prod] == [item.step_id for item in items]


def test_status_and_escalation() -> None:
    assert incident_status(has_signal=False, checklist_size=0) == "no_incident"
    assert incident_status(has_signal=True, checklist_size=0) == "escalate"
    assert incident_status(has_signal=True, checklist_size=3) == "action_required"
    escalated = build_escalation("escalate", "storage-node", None, "no runbook")
    assert escalated.required and escalated.owner_hint == "storage-node" and escalated.reason == "no runbook"
    handled = build_escalation("action_required", "orders-api", "orders-team", "unused")
    assert not handled.required and handled.owner_hint == "orders-team" and handled.reason is None


def test_time_window_filters_records_and_keeps_untimed_lines() -> None:
    records = parse_logs(
        "2026-12-05T02:00:00Z ERROR [a] early\n"
        "2026-12-05T02:10:00Z ERROR [a] inside\n"
        "a line with no timestamp\n"
        "2026-12-05T02:30:00Z ERROR [a] late\n"
    )
    context = UserContext(window_start="2026-12-05T02:05:00", window_end="2026-12-05T02:20:00Z")
    assert [record.message for record in apply_time_window(records, context)] == ["inside", "a line with no timestamp"]
    assert apply_time_window(records, UserContext()) == records
    only_start = UserContext(window_start="2026-12-05T02:20:00Z")
    assert [record.message for record in apply_time_window(records, only_start)][-1] == "late"


def test_malformed_time_window_is_rejected() -> None:
    with pytest.raises(ValueError, match="window_end"):
        apply_time_window([], UserContext(window_end="yesterday"))
