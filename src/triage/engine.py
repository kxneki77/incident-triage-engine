"""The triage engine: noisy logs plus a runbook repository in, a strict JSON incident report out.

Pipeline, one module per step:
 1. size check ............ ingest.check_limits
 2. redact secrets ........ security.redact
 3. cap long lines ........ ingest.cap_line_length (cut and marked past 8192 characters)
    parse ................. ingest.parse_logs
 4. flag injection in logs  security.scan_for_injection
 5. time window ........... context.apply_time_window
 6. filter noise .......... noise.filter_noise
 7. correlate ............. correlate.correlate
 8. retrieve (RAG) ........ retrieval (BM25 over runbooks.load_index)
 9. decide ................ a `Reasoner` (the AI) or offline.offline_decision; on failure, fall back
10. ground ................ grounding.ground (IDs checked, text copied verbatim, commands guarded)
11. context rules ......... context (severity, approval gates, order, escalation)
12. assemble .............. schema.IncidentReport

Offline output is byte-identical across runs: IDs are hashes of the inputs and every
timestamp comes from the logs, never the clock.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from triage.config import MAX_CANDIDATE_STEPS, MAX_SIGNAL_CLUSTERS
from triage.context import (
    apply_context,
    apply_time_window,
    assess_severity,
    build_escalation,
    incident_status,
)
from triage.correlate import Correlation, build_timeline, correlate
from triage.grounding import GroundedOutput, ground
from triage.ingest import LogRecord, as_utc, cap_line_length, check_limits, parse_logs
from triage.noise import Cluster, filter_noise, mentions_failure
from triage.offline import offline_decision, offline_root
from triage.retrieval import ScoredStep, best_runbook, candidate_steps, retrieve
from triage.runbooks import RunbookIndex, load_index
from triage.schema import (
    ChecklistItem,
    Escalation,
    Evidence,
    Grounding,
    Incident,
    IncidentReport,
    InjectionFlag,
    Inputs,
    LlmUsage,
    NoiseStats,
    RootCause,
    SecurityReport,
    SignalCluster,
    TimeWindow,
    TriageDecision,
    UserContext,
)
from triage.security import redact, scan_for_injection

_EXCERPT_CHARS = 300
_SAMPLE_CHARS = 500
_STACK_LINES = 20
_EVIDENCE_LINES = 5
TITLE_CHARS = 120  # the headline on the page, in the CLI summary and in every webhook
_FALLBACK_REASON_CHARS = 300
_UNREAD_LINES_SHOWN = 5  # line numbers listed in an escalation for unread failure lines
_NO_MATCH_REASON = (
    "No runbook step reached the retrieval threshold for the root signal; escalating instead of inventing a fix."
)
_NOTHING_SELECTED_REASON = "No grounded runbook step was selected; escalating instead of inventing a fix."


class ReasonerError(RuntimeError):
    """Raised by a reasoner that cannot return a valid decision; the engine then falls back."""


@dataclass(frozen=True)
class TriageCase:
    """Everything a reasoner may see: redacted signal, the chain, candidate steps and context."""

    signal: tuple[Cluster, ...]
    correlation: Correlation
    candidates: tuple[ScoredStep, ...]
    context: UserContext
    offline: TriageDecision


@dataclass(frozen=True)
class ReasonerResult:
    """A reasoner's decision (IDs only) and its token use."""

    decision: TriageDecision
    usage: LlmUsage | None = None


class Reasoner(Protocol):
    """Structured-prompting reasoner (the Gemini layer plugs in here)."""

    def decide(self, case: TriageCase) -> ReasonerResult:
        """Return a decision that uses only IDs from `case`; raise `ReasonerError` on failure."""
        ...


def scan_logs(records: Sequence[LogRecord]) -> list[InjectionFlag]:
    """Flag every log line that reads like an instruction to the AI, citing its line number."""
    return [
        InjectionFlag(source="log", location=f"log:{record.line_start}", pattern=hit.pattern, excerpt=hit.excerpt[:200])
        for record in records
        for hit in scan_for_injection("\n".join([record.message, *record.stack]))
    ]


def to_signal_cluster(cluster: Cluster) -> SignalCluster:
    """Convert an internal cluster into its report form."""
    return SignalCluster(
        cluster_id=cluster.cluster_id,
        template=cluster.template,
        level=cluster.level,
        count=cluster.count,
        first_seen=cluster.first.ts_text,
        last_seen=cluster.last.ts_text,
        services=[cluster.service],
        sample=cluster.first.message[:_SAMPLE_CHARS],
        log_lines=[record.line_start for record in cluster.records[:_EVIDENCE_LINES]],
        stack_trace=cluster.stack[:_STACK_LINES],
        score=cluster.score,
    )


def _evidence(cluster: Cluster) -> Evidence:
    """Cite the log lines where a cluster occurs, with a short excerpt."""
    return Evidence(
        cluster_id=cluster.cluster_id,
        log_lines=[record.line_start for record in cluster.records[:_EVIDENCE_LINES]],
        excerpt=cluster.first.message[:_EXCERPT_CHARS],
    )


def _time_window(chain: Sequence[Cluster]) -> TimeWindow:
    """First and last timestamp of the incident chain, as written in the logs."""
    stamped = [record for cluster in chain for record in (cluster.first, cluster.last) if record.timestamp]
    if not stamped:
        return TimeWindow(start=None, end=None)
    ordered = sorted(stamped, key=lambda record: (as_utc(record.timestamp), record.line_start))
    return TimeWindow(start=ordered[0].ts_text, end=ordered[-1].ts_text)


def _candidates(index: RunbookIndex, signal: Sequence[Cluster], offline: TriageDecision) -> list[ScoredStep]:
    """Steps shown to the reasoner: top retrieval hits over all signal, plus every offline step."""
    shown = candidate_steps(index, signal, MAX_CANDIDATE_STEPS)
    present = {item.step.step_id for item in shown}
    root = next(cluster for cluster in signal if cluster.cluster_id == offline.root_cause_cluster_id)
    root_scores = {item.step.step_id: item for item in retrieve(index, root)}
    extra = [root_scores[step.step_id] for step in offline.selected_steps if step.step_id not in present]
    return [*shown, *extra]


def _decide(reasoner: Reasoner | None, case: TriageCase) -> tuple[TriageDecision, LlmUsage | None, str | None]:
    """Ask the reasoner; on `ReasonerError`, return the offline decision and the reason."""
    if reasoner is None:
        return case.offline, None, None
    try:
        result = reasoner.decide(case)
    except ReasonerError as error:
        return case.offline, None, str(error)[:_FALLBACK_REASON_CHARS] or type(error).__name__
    return result.decision, result.usage, None


def _all_cited(index: RunbookIndex, checklist: Sequence[ChecklistItem]) -> bool:
    """True when every checklist item cites a real runbook step with the file's current hash."""
    for item in checklist:
        step = index.get(item.step_id)
        if step is None or step.sha256 != item.citation.sha256 or step.command != item.command:
            return False
    return True


def report_id(logs_sha256: str, runbooks_sha256: str, context: UserContext) -> str:
    """A stable report ID: a hash of exactly what was analysed (logs, runbooks and context)."""
    material = f"{logs_sha256}|{runbooks_sha256}|{context.model_dump_json()}"
    return "INC-" + hashlib.sha256(material.encode()).hexdigest()[:16]


def _unread_failures_header(unread_failures: Sequence[LogRecord]) -> tuple[Incident, Escalation]:
    """The SEV3 `escalate` header for unread lines that mention failures: a human must read them."""
    lines = [record.line_start for record in unread_failures]
    incident = Incident(
        title=incident_title("unknown", unread_failures[0].message, "", TITLE_CHARS),
        severity="SEV3",
        severity_rule=f"SEV3: no parsed signal, but {len(lines)} unread log line(s) mention failures",
        status="escalate",
        affected_services=[],
        time_window=TimeWindow(start=None, end=None),
    )
    reason = (
        f"{len(lines)} log line(s) in a format the engine does not read mention failures (lines "
        f"{', '.join(map(str, lines[:_UNREAD_LINES_SHOWN]))}{' ...' if len(lines) > _UNREAD_LINES_SHOWN else ''}). "
        "A human must read them; no root cause or runbook was chosen."
    )
    return incident, Escalation(required=True, reason=reason, owner_hint=None)


def _no_incident(
    inputs: Inputs,
    noise_stats: NoiseStats,
    security: SecurityReport,
    signal: Sequence[Cluster],
    unread_failures: Sequence[LogRecord] = (),
) -> IncidentReport:
    """The report for logs with no signal: SEV4 `no_incident`, unless unread lines mention failures.

    A line no parser could read (level UNKNOWN) that holds a failure word may be an error in a
    format the engine does not know, so the report escalates to a human instead of an all-clear.
    """
    if unread_failures:
        incident, escalation = _unread_failures_header(unread_failures)
    else:
        incident = Incident(
            title="No incident signal found",
            severity="SEV4",
            severity_rule="SEV4: no signal clusters in the logs",
            status="no_incident",
            affected_services=[],
            time_window=TimeWindow(start=None, end=None),
        )
        escalation = build_escalation("no_incident", None, None, "")
    return IncidentReport(
        report_id=report_id(inputs.logs_sha256, inputs.runbooks_sha256, inputs.context),
        inputs=inputs,
        mode="offline",
        fallback_reason=None,
        incident=incident,
        root_cause=None,
        timeline=[],
        signal_clusters=[to_signal_cluster(cluster) for cluster in signal],
        remediation_checklist=[],
        noise_stats=noise_stats,
        grounding=Grounding(all_steps_cited=True, rejected=[]),
        security=security,
        escalation=escalation,
        llm_usage=None,
    )


def _root_cause(
    signal: Sequence[Cluster], correlation: Correlation, grounded: GroundedOutput, confidence: float
) -> tuple[Cluster, RootCause]:
    """The grounded root cluster and its evidence: the root first, then the rest of its chain."""
    root = next(cluster for cluster in signal if cluster.cluster_id == grounded.root_cluster_id)
    in_chain = any(cluster.cluster_id == root.cluster_id for cluster in correlation.chain)
    supporting = [cluster for cluster in correlation.chain if cluster is not root] if in_chain else []
    return root, RootCause(
        cluster_id=root.cluster_id,
        summary=grounded.summary,
        evidence=[_evidence(cluster) for cluster in [root, *supporting]],
        confidence=confidence,
        reasoning_trail=grounded.reasoning_trail,
    )


def incident_title(service: str, message: str, fallback: str, limit: int = TITLE_CHARS) -> str:
    """A headline that reads like the log line: `service: first redacted message`, cut at a word to `limit` chars.

    `fallback` (the cluster's masked template) is used when the message is blank, e.g. a stack-only record.
    """
    text = f"{service}: {' '.join(message.split()) or ' '.join(fallback.split())}"
    if len(text) <= limit:
        return text
    cut = text[: limit - 1]
    space = cut.rfind(" ")
    if space > limit // 2:
        cut = cut[:space]
    return cut.rstrip(" ,;:.-") + "…"


def _incident(root: Cluster, correlation: Correlation, context: UserContext, checklist_size: int) -> Incident:
    """The incident header: title, rule-based severity, status, affected services and time window."""
    severity, severity_rule = assess_severity(correlation.chain, context)
    services = correlation.services if root.service in correlation.services else [root.service, *correlation.services]
    return Incident(
        title=incident_title(root.service, root.first.message, root.template),
        severity=severity,
        severity_rule=severity_rule,
        status=incident_status(has_signal=True, checklist_size=checklist_size),
        affected_services=services,
        time_window=_time_window(correlation.chain),
    )


def _escalation(
    incident: Incident, root: Cluster, index: RunbookIndex, checklist: Sequence[ChecklistItem], has_match: bool
) -> Escalation:
    """Who owns the fix (the first cited runbook's owner, else the root service), and why escalation may be needed."""
    owner_step = index.get(checklist[0].step_id) if checklist else None
    reason = _NOTHING_SELECTED_REASON if has_match else _NO_MATCH_REASON
    return build_escalation(incident.status, root.service, owner_step.owner if owner_step else None, reason)


def _inputs(log_text: str, total_lines: int, truncated_lines: int, index: RunbookIndex, context: UserContext) -> Inputs:
    """What was analysed: the hashes of the logs and runbooks, the line counts and the user's context."""
    return Inputs(
        logs_sha256=hashlib.sha256(log_text.encode("utf-8")).hexdigest(),
        runbooks_sha256=index.sha256,
        log_lines=total_lines,
        truncated_lines=truncated_lines,
        runbook_files=index.files,
        context=context,
    )


def triage(
    log_text: str,
    runbook_dir: Path,
    context: UserContext | None = None,
    reasoner: Reasoner | None = None,
) -> IncidentReport:
    """Triage one incident: correlate the logs to a root cause and cite runbook steps to fix it.

    Raises `IngestError` for oversized input and `ValueError` for a malformed time window.
    """
    context = context or UserContext()
    total_lines = check_limits(log_text)
    clean_text, redactions = redact(log_text)  # before the cut, so no secret is left half-matched
    capped_text, truncated_lines = cap_line_length(clean_text)
    parsed = parse_logs(capped_text)
    log_flags = scan_logs(parsed)
    signal, noise_stats = filter_noise(apply_time_window(parsed, context), total_lines, MAX_SIGNAL_CLUSTERS)
    correlation = correlate(signal, context)
    index = load_index(runbook_dir)
    inputs = _inputs(log_text, total_lines, truncated_lines, index, context)
    security = SecurityReport(redactions=redactions, injection_flags=[*log_flags, *index.injection_flags])
    offline_root_cluster = offline_root(correlation)
    if offline_root_cluster is None:
        unread = [record for record in parsed if record.level == "UNKNOWN" and mentions_failure(record.message)]
        return _no_incident(inputs, noise_stats, security, signal, unread)

    root_scores = retrieve(index, offline_root_cluster)
    offline = offline_decision(correlation, root_scores, context)
    candidates = _candidates(index, signal, offline)
    case = TriageCase(tuple(signal), correlation, tuple(candidates), context, offline)
    decision, usage, fallback_reason = _decide(reasoner, case)

    grounded = ground(decision, candidates, {cluster.cluster_id for cluster in signal}, offline_root_cluster.cluster_id)
    checklist = apply_context(grounded.checklist, context)
    root, root_cause = _root_cause(signal, correlation, grounded, decision.confidence)
    incident = _incident(root, correlation, context, len(checklist))
    return IncidentReport(
        report_id=report_id(inputs.logs_sha256, index.sha256, context),
        inputs=inputs,
        mode="llm" if reasoner is not None and fallback_reason is None else "offline",
        fallback_reason=fallback_reason,
        incident=incident,
        root_cause=root_cause,
        timeline=build_timeline(correlation),
        signal_clusters=[to_signal_cluster(cluster) for cluster in signal],
        remediation_checklist=checklist,
        noise_stats=noise_stats,
        grounding=Grounding(all_steps_cited=_all_cited(index, checklist), rejected=grounded.rejected),
        security=security,
        escalation=_escalation(incident, root, index, checklist, best_runbook(root_scores) is not None),
        llm_usage=usage,
    )
