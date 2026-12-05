"""User context rules: severity, approval gates, step order, escalation and the time window.

The operator's environment and affected service change the decisions, by stated rules:
- severity: no signal -> SEV4; not prod -> SEV3; prod with a FATAL event, 3 or more services
  in the chain or 50 or more error events -> SEV1; any other prod incident -> SEV2.
- approval: a destructive step needs approval in prod.
- order: the runbook's order (or the AI's) is kept in every environment, because moving safe
  steps first would put a verification step ahead of the action it verifies.
- escalation: when no runbook step is grounded, the status is `escalate`, never an invented fix.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from typing import Literal

from triage.ingest import LogRecord, as_utc, parse_timestamp
from triage.noise import Cluster
from triage.schema import ChecklistItem, Escalation, Severity, UserContext

Status = Literal["action_required", "escalate", "no_incident"]
SEV1_SERVICE_COUNT = 3
SEV1_ERROR_EVENTS = 50


def assess_severity(chain: Sequence[Cluster], context: UserContext) -> tuple[Severity, str]:
    """Return the severity and the stated rule that produced it."""
    if not chain:
        return "SEV4", "SEV4: no signal clusters in the logs"
    if context.environment != "prod":
        return "SEV3", f"SEV3: environment is {context.environment}, not prod"
    services = len({cluster.service for cluster in chain})
    errors = sum(cluster.count for cluster in chain if cluster.level in ("ERROR", "FATAL"))
    if any(cluster.level == "FATAL" for cluster in chain):
        return "SEV1", "SEV1: prod and a FATAL event in the incident chain"
    if services >= SEV1_SERVICE_COUNT:
        return "SEV1", f"SEV1: prod and {services} services in the incident chain (>= {SEV1_SERVICE_COUNT})"
    if errors >= SEV1_ERROR_EVENTS:
        return "SEV1", f"SEV1: prod and {errors} error events in the incident chain (>= {SEV1_ERROR_EVENTS})"
    return "SEV2", f"SEV2: prod, no FATAL, {services} service(s) and {errors} error events (below SEV1 thresholds)"


def needs_approval(destructive: bool, context: UserContext) -> bool:
    """A destructive step needs a human's approval before it runs in prod."""
    return destructive and context.environment == "prod"


def apply_context(items: Sequence[ChecklistItem], context: UserContext) -> list[ChecklistItem]:
    """Set the approval gate on each step for the environment and number the checklist 1..n."""
    return [
        item.model_copy(update={"order": order, "requires_approval": needs_approval(item.destructive, context)})
        for order, item in enumerate(items, start=1)
    ]


def incident_status(has_signal: bool, checklist_size: int) -> Status:
    """`no_incident` without signal, `escalate` without a grounded step, else `action_required`."""
    if not has_signal:
        return "no_incident"
    return "action_required" if checklist_size else "escalate"


def build_escalation(status: Status, root_service: str | None, runbook_owner: str | None, reason: str) -> Escalation:
    """Escalate to the service's owners when no runbook covers the incident; else name the runbook owner."""
    if status == "escalate":
        return Escalation(required=True, reason=reason, owner_hint=root_service)
    return Escalation(required=False, reason=None, owner_hint=runbook_owner)


def apply_time_window(records: Sequence[LogRecord], context: UserContext) -> list[LogRecord]:
    """Drop records outside the operator's window; records without a timestamp are kept.

    Raises `ValueError` when a window bound is not an ISO-8601 timestamp.
    """
    start, end = _window_bounds(context)
    if start is None and end is None:
        return list(records)
    return [record for record in records if _in_window(as_utc(record.timestamp), start, end)]


def _window_bounds(context: UserContext) -> tuple[datetime | None, datetime | None]:
    """The operator's window bounds in UTC; raise `ValueError` for a bound that is not ISO-8601."""
    bounds = []
    for name, raw in (("window_start", context.window_start), ("window_end", context.window_end)):
        moment = as_utc(parse_timestamp(raw))
        if raw and moment is None:
            raise ValueError(f"{name} is not an ISO-8601 timestamp")
        bounds.append(moment)
    start, end = bounds
    return start, end


def _in_window(moment: datetime | None, start: datetime | None, end: datetime | None) -> bool:
    """True for an untimed record, or one inside every bound that is set (both ends inclusive)."""
    return moment is None or ((start is None or moment >= start) and (end is None or moment <= end))
