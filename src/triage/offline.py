"""The offline reasoner: a deterministic `TriageDecision` built only from evidence.

It runs without an API key, and it is the fallback whenever the AI fails. The root cause is
chosen by `offline_root`: the earliest cluster in the incident chain, unless that cluster has
no stack trace and is not a change event. Then it is read as a symptom (a gateway 504 logged
before the pool error behind it) and the cause is the first linked cluster with a stack trace,
or else the first cluster of a chain service its message names (`-> orders-api`). The steps are
every usable step of the runbook that best matches the chosen root, in runbook order.
"""

from __future__ import annotations

from collections.abc import Sequence

from triage.correlate import Correlation, mentions
from triage.noise import Cluster
from triage.retrieval import MATCH_THRESHOLD, RunbookMatch, ScoredStep, best_runbook
from triage.schema import (
    MAX_SELECTED_STEPS,
    MAX_SUMMARY_CHARS,
    MAX_TRAIL_STEPS,
    SelectedStep,
    TriageDecision,
    UserContext,
)

_SAMPLE_CHARS = 160
_NOTE_CHARS = 160


def _describe(cluster: Cluster) -> str:
    """Short evidence label: ID, service, level, first timestamp and log line."""
    return (
        f"{cluster.cluster_id} [{cluster.service}] {cluster.level} at {cluster.first.ts_text or 'unknown time'} "
        f"(log line {cluster.first.line_start}, {cluster.count}x)"
    )


def offline_root(correlation: Correlation) -> Cluster | None:
    """The offline root cause: the chain's earliest cluster, unless it reads as a symptom.

    An earliest cluster with no stack trace that is not a change event is read as a symptom (a
    timeout or 5xx reported by a caller) when the chain offers better evidence, in this order:
    1. the first cluster in time that carries a stack trace;
    2. else, when its message names another service in the chain (`-> orders-api`, `upstream
       payments-db`), that service's first cluster: the caller is pointing at the callee.
    A change event (a deploy or config rollout) stays the root even without a stack trace.
    """
    earliest = correlation.earliest
    if earliest is None or earliest.stack or earliest.is_change:
        return earliest
    with_stack = next((cluster for cluster in correlation.chain if cluster.stack), None)
    return with_stack or _named_callee(correlation, earliest) or earliest


def _named_callee(correlation: Correlation, earliest: Cluster) -> Cluster | None:
    """The first chain cluster of a service that `earliest`'s message names, other than its own."""
    message = earliest.first.message
    named = [
        service
        for service in correlation.services
        if service not in (earliest.service, "unknown") and mentions(message, service)
    ]
    return next((cluster for cluster in correlation.chain if cluster.service in named), None)


def change_note_service(correlation: Correlation, context: UserContext) -> str | None:
    """The first chain service that the operator's change note names as a whole word, if any."""
    note = context.change_note
    if not note:
        return None
    return next((service for service in correlation.services if service != "unknown" and mentions(note, service)), None)


def _summary(root: Cluster, correlation: Correlation, match: RunbookMatch | None) -> str:
    """One or two sentences on what broke, quoting the root's first log line."""
    sample = root.first.message[:_SAMPLE_CHARS]
    chain_size = len(correlation.chain)
    linked = f" {chain_size - 1} other cluster(s) are linked to it." if chain_size > 1 else ""
    fix = f" Best runbook: {match.name}." if match else " No runbook matches; escalating."
    if root is correlation.earliest:
        return f"Earliest signal in the incident chain: {root.service} logged '{sample}'.{linked}{fix}"
    if root.stack:
        return f"First stack trace in the incident chain: {root.service} logged '{sample}'.{linked}{fix}"
    return f"The service the earliest signal points at: {root.service} logged '{sample}'.{linked}{fix}"


def _trail(correlation: Correlation, root: Cluster, match: RunbookMatch | None, context: UserContext) -> list[str]:
    """The evidence trail: earliest signal, root choice, change note, links, red herrings, runbook choice."""
    earliest = correlation.earliest or root
    trail = [f"Earliest signal in the incident chain: {_describe(earliest)}."]
    if root is not earliest:
        trail.append(_root_choice(root, earliest))
    if noted := change_note_service(correlation, context):
        note = (context.change_note or "")[:_NOTE_CHARS]
        corroborated = " and the logs record a change event" if _has_change(correlation) else ""
        trail.append(f"Operator change note names {noted}{corroborated}: '{note}'.")
    if correlation.links:
        joined = "; ".join(f"{link.source}~{link.target} ({', '.join(link.reasons)})" for link in correlation.links)
        trail.append(f"Linked by: {joined}.")
    if correlation.unlinked:
        herrings = ", ".join(f"{cluster.cluster_id} [{cluster.service}]" for cluster in correlation.unlinked)
        trail.append(f"Set aside as unlinked (red herrings): {herrings}.")
    trail.append(_runbook_choice(match))
    return trail


def _root_choice(root: Cluster, earliest: Cluster) -> str:
    """Why a later cluster, not the earliest one, was chosen as the root cause."""
    why = (
        "the first cluster with a stack trace" if root.stack else f"the first cluster of {root.service}, which it names"
    )
    return (
        f"Root cause: {_describe(root)}, {why}. {earliest.cluster_id} "
        f"[{earliest.service}] has no stack trace and is not a change event, so it is read as a symptom."
    )


def _runbook_choice(match: RunbookMatch | None) -> str:
    """The best-matching runbook and the terms it matched on, or why none was chosen."""
    if match:
        return f"Best runbook: {match.name} (BM25 {match.score:.2f}; matched: {', '.join(match.matched_terms)})."
    return f"No runbook step reached the BM25 threshold of {MATCH_THRESHOLD:.1f}."


def _has_change(correlation: Correlation) -> bool:
    """True when the chain holds a change event (a deploy or config rollout)."""
    return any(cluster.is_change for cluster in correlation.chain)


def _confidence(correlation: Correlation, root: Cluster, match: RunbookMatch | None, context: UserContext) -> float:
    """A stated heuristic: base 0.4, +0.2 runbook match, +0.1 stack trace, +0.1 linked chain, -0.1 when
    the root is not the earliest cluster (an inference, not an observation), +0.1 when the operator's
    change note names a chain service and the logs record a change event (two sources agree)."""
    confidence = 0.4
    confidence += 0.2 if match else 0.0
    confidence += 0.1 if root.stack else 0.0
    confidence += 0.1 if len(correlation.chain) > 1 else 0.0
    confidence -= 0.1 if root is not correlation.earliest else 0.0
    confidence += 0.1 if change_note_service(correlation, context) and _has_change(correlation) else 0.0
    return round(min(confidence, 1.0), 2)


def offline_decision(
    correlation: Correlation, root_scores: Sequence[ScoredStep], context: UserContext | None = None
) -> TriageDecision:
    """Decide deterministically: `offline_root` as the root, the best runbook's steps in order.

    `root_scores` is the retrieval result for that root (every usable step, best first). A change
    note that names a chain service is quoted in the trail, and raises confidence when the logs
    also record a change event.
    Raises `ValueError` when there is no root (no signal), since there is nothing to decide.
    """
    context = context or UserContext()
    root = offline_root(correlation)
    if root is None:
        raise ValueError("no signal clusters: nothing to decide")
    match = best_runbook(root_scores)
    steps = sorted(
        (item for item in root_scores if match and item.step.runbook == match.name),
        key=lambda item: item.step.line_start,
    )
    selected = [
        SelectedStep(
            step_id=item.step.step_id,
            reason=f"{item.step.section} step of '{item.step.title}', the runbook that best matches {root.cluster_id}.",
        )
        for item in steps
    ]
    return TriageDecision(
        root_cause_cluster_id=root.cluster_id,
        summary=_summary(root, correlation, match)[:MAX_SUMMARY_CHARS],
        reasoning_trail=_trail(correlation, root, match, context)[:MAX_TRAIL_STEPS],
        selected_steps=selected[:MAX_SELECTED_STEPS],
        confidence=_confidence(correlation, root, match, context),
    )
