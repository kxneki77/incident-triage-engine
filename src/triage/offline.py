"""The offline reasoner: a deterministic `TriageDecision` built only from evidence.

It runs without an API key, and it is the fallback whenever the AI fails. The root cause is
the earliest cluster in the incident chain; the steps are every usable step of the runbook
that best matches that cluster, in runbook order. Its known limit is stated in the trail:
when a symptom is logged before its cause, the earliest error is the symptom.
"""

from __future__ import annotations

from collections.abc import Sequence

from triage.correlate import Correlation
from triage.noise import Cluster
from triage.retrieval import MATCH_THRESHOLD, RunbookMatch, ScoredStep, best_runbook
from triage.schema import SelectedStep, TriageDecision

_SAMPLE_CHARS = 160


def _describe(cluster: Cluster) -> str:
    """Short evidence label: ID, service, level, first timestamp and log line."""
    return (
        f"{cluster.cluster_id} [{cluster.service}] {cluster.level} at {cluster.first.ts_text or 'unknown time'} "
        f"(log line {cluster.first.line_start}, {cluster.count}x)"
    )


def _looks_like_symptom(root: Cluster, later: Cluster) -> bool:
    """True when a later cluster carries a stack trace the root lacks and the root is not a change event."""
    return bool(later.stack) and not root.stack and not root.is_change


def _summary(root: Cluster, chain_size: int, match: RunbookMatch | None) -> str:
    """One or two sentences on what broke, quoting the earliest signal."""
    sample = root.first.message[:_SAMPLE_CHARS]
    linked = f" {chain_size - 1} later cluster(s) are linked to it." if chain_size > 1 else ""
    fix = f" Best runbook: {match.name}." if match else " No runbook matches; escalating."
    return f"Earliest signal in the incident chain: {root.service} logged '{sample}'.{linked}{fix}"


def _trail(correlation: Correlation, root: Cluster, match: RunbookMatch | None) -> list[str]:
    """The evidence trail: earliest signal, links used, red herrings, runbook choice, caveat."""
    trail = [f"Earliest signal in the incident chain: {_describe(root)}."]
    if correlation.links:
        joined = "; ".join(f"{link.source}~{link.target} ({', '.join(link.reasons)})" for link in correlation.links)
        trail.append(f"Linked by: {joined}.")
    if correlation.unlinked:
        herrings = ", ".join(f"{cluster.cluster_id} [{cluster.service}]" for cluster in correlation.unlinked)
        trail.append(f"Set aside as unlinked (red herrings): {herrings}.")
    if match:
        trail.append(f"Best runbook: {match.name} (BM25 {match.score:.2f}; matched: {', '.join(match.matched_terms)}).")
    else:
        trail.append(f"No runbook step reached the BM25 threshold of {MATCH_THRESHOLD:.1f}.")
    later_with_stack = [cluster for cluster in correlation.chain[1:] if _looks_like_symptom(root, cluster)]
    if later_with_stack:
        trail.append(
            f"Caution: {later_with_stack[0].cluster_id} [{later_with_stack[0].service}] is logged later but carries "
            "a stack trace; the earliest error may be a symptom, not the cause."
        )
    return trail


def _confidence(correlation: Correlation, root: Cluster, match: RunbookMatch | None) -> float:
    """A stated heuristic: base 0.4, +0.2 runbook match, +0.1 stack trace, +0.1 linked chain, -0.2 if the
    root may be a symptom."""
    confidence = 0.4
    confidence += 0.2 if match else 0.0
    confidence += 0.1 if root.stack else 0.0
    confidence += 0.1 if len(correlation.chain) > 1 else 0.0
    if any(_looks_like_symptom(root, cluster) for cluster in correlation.chain[1:]):
        confidence -= 0.2
    return round(confidence, 2)


def offline_decision(correlation: Correlation, root_scores: Sequence[ScoredStep]) -> TriageDecision:
    """Decide deterministically: earliest chain cluster as root, best runbook's steps in order.

    `root_scores` is the retrieval result for the root cluster (every usable step, best first).
    Raises `ValueError` when there is no root (no signal), since there is nothing to decide.
    """
    root = correlation.root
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
        summary=_summary(root, len(correlation.chain), match)[:600],
        reasoning_trail=_trail(correlation, root, match)[:6],
        selected_steps=selected[:12],
        confidence=_confidence(correlation, root, match),
    )
