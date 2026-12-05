"""The strict JSON incident report (schema v1) and the AI's decision contract.

`IncidentReport` is the predefined schema for webhook integration: every model forbids
unknown fields, so a report either validates exactly or is rejected. The committed
`schema/incident_report.v1.json` is generated from these models (see `export_json_schema`).

`TriageDecision` is the only shape the AI may answer with: IDs it was shown, never commands.
"""

from __future__ import annotations

import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION: Literal["1.0"] = "1.0"

Severity = Literal["SEV1", "SEV2", "SEV3", "SEV4"]
Level = Literal["DEBUG", "INFO", "WARN", "ERROR", "FATAL", "UNKNOWN"]
Environment = Literal["prod", "staging", "dev"]


class StrictModel(BaseModel):
    """Base for every schema model: unknown fields are an error, not ignored."""

    model_config = ConfigDict(extra="forbid")


# --- the AI's answer contract -------------------------------------------------------------

MAX_SUMMARY_CHARS = 600
MAX_TRAIL_STEPS = 6
MAX_SELECTED_STEPS = 12


class SelectedStep(StrictModel):
    """One runbook step the AI chose, by ID only, with a short reason."""

    step_id: str = Field(description="Exactly one of the candidate step IDs shown.")
    reason: str = Field(max_length=400, description="Why this step applies, in plain words.")


class TriageDecision(StrictModel):
    """What the AI is allowed to return. Commands are never part of it."""

    root_cause_cluster_id: str = Field(description="Exactly one of the cluster IDs shown.")
    summary: str = Field(max_length=MAX_SUMMARY_CHARS, description="One or two sentences on what broke.")
    reasoning_trail: list[str] = Field(max_length=MAX_TRAIL_STEPS, description="Short evidence-based steps.")
    selected_steps: list[SelectedStep] = Field(max_length=MAX_SELECTED_STEPS)
    confidence: float = Field(ge=0.0, le=1.0)


MAX_SERVICE_CHARS = 80
MAX_CHANGE_NOTE_CHARS = 500
MAX_TIMESTAMP_CHARS = 40

# --- the incident report --------------------------------------------------------------------


class UserContext(StrictModel):
    """Optional operator context that changes severity, approval gates, the primary chain and the time window."""

    environment: Environment = "prod"
    affected_service: str | None = Field(default=None, max_length=MAX_SERVICE_CHARS)
    change_note: str | None = Field(default=None, max_length=MAX_CHANGE_NOTE_CHARS)
    window_start: str | None = Field(default=None, description="ISO-8601; earlier lines ignored.")
    window_end: str | None = Field(default=None, description="ISO-8601; later lines ignored.")


class Inputs(StrictModel):
    """Hashes of exactly what was analysed, so a report can be reproduced and audited."""

    logs_sha256: str
    runbooks_sha256: str
    log_lines: int
    truncated_lines: int = Field(
        default=0, description="Lines longer than 8192 characters, cut and marked before parsing."
    )
    runbook_files: list[str]
    context: UserContext


class TimeWindow(StrictModel):
    """First and last timestamp of the incident's signal, taken from the logs."""

    start: str | None
    end: str | None


class Incident(StrictModel):
    """Headline facts for the on-call engineer and the receiving webhook."""

    title: str
    severity: Severity
    severity_rule: str = Field(description="The stated rule that produced the severity.")
    status: Literal["action_required", "escalate", "no_incident"]
    affected_services: list[str]
    time_window: TimeWindow


class Evidence(StrictModel):
    """Log lines that support the root cause, cited by line number."""

    cluster_id: str
    log_lines: list[int]
    excerpt: str


class RootCause(StrictModel):
    """The root-cause finding and the trail of evidence behind it."""

    cluster_id: str
    summary: str
    evidence: list[Evidence]
    confidence: float = Field(ge=0.0, le=1.0)
    reasoning_trail: list[str]


class TimelineEvent(StrictModel):
    """One correlated event in the incident, in log order."""

    timestamp: str | None
    cluster_id: str
    service: str
    level: Level
    event: str
    log_line: int


class SignalCluster(StrictModel):
    """A group of log lines that share a template, kept because it carries signal."""

    cluster_id: str
    template: str
    level: Level
    count: int
    first_seen: str | None
    last_seen: str | None
    services: list[str]
    sample: str
    log_lines: list[int] = Field(description="Up to 5 line numbers where it occurs.")
    stack_trace: list[str]
    score: float


class Citation(StrictModel):
    """Where a step's text and command were copied from, verbatim."""

    file: str
    section: str
    line_start: int
    line_end: int
    sha256: str


class Retrieval(StrictModel):
    """Why retrieval surfaced this step: BM25 score and the matched terms."""

    score: float
    matched_terms: list[str]


class ChecklistItem(StrictModel):
    """One remediation step. `action` and `command` are copied from the runbook, never written."""

    order: int
    step_id: str
    action: str
    command: str | None
    citation: Citation
    destructive: bool
    requires_approval: bool
    rationale: str
    retrieval: Retrieval


class NoiseStats(StrictModel):
    """How much background spam was separated from signal."""

    total_lines: int
    records: int
    clusters: int
    signal_clusters: int
    noise_records_removed: int
    noise_ratio: float


class Rejection(StrictModel):
    """Something the AI produced that the grounding guard refused."""

    kind: Literal["unknown_step_id", "unknown_cluster_id", "ungrounded_command", "duplicate_step"]
    value: str
    reason: str


class Grounding(StrictModel):
    """Proof of the zero-hallucination guarantee for this report."""

    all_steps_cited: bool
    rejected: list[Rejection]


class InjectionFlag(StrictModel):
    """A log line or runbook step that looked like an instruction aimed at the AI."""

    source: Literal["log", "runbook"]
    location: str
    pattern: str
    excerpt: str


class SecurityReport(StrictModel):
    """What was redacted before the AI saw anything, and which inputs were flagged."""

    redactions: dict[str, int]
    injection_flags: list[InjectionFlag]


class Escalation(StrictModel):
    """Set when no runbook covers the incident: the tool escalates rather than invents."""

    required: bool
    reason: str | None
    owner_hint: str | None


class LlmUsage(StrictModel):
    """Token use of the AI call (absent in offline mode)."""

    model: str
    prompt_tokens: int
    output_tokens: int


class IncidentReport(StrictModel):
    """Incident report schema v1: the contract for API, CLI and webhook consumers."""

    schema_version: Literal["1.0"] = SCHEMA_VERSION
    report_id: str
    inputs: Inputs
    mode: Literal["llm", "offline"]
    fallback_reason: str | None
    incident: Incident
    root_cause: RootCause | None
    timeline: list[TimelineEvent]
    signal_clusters: list[SignalCluster]
    remediation_checklist: list[ChecklistItem]
    noise_stats: NoiseStats
    grounding: Grounding
    security: SecurityReport
    escalation: Escalation
    llm_usage: LlmUsage | None


def export_json_schema() -> str:
    """Return the published JSON Schema for `IncidentReport`, formatted for committing."""
    schema = IncidentReport.model_json_schema()
    schema["$id"] = "https://github.com/kxneki77/incident-triage-engine/schema/incident_report.v1.json"
    return json.dumps(schema, indent=2, sort_keys=True) + "\n"
