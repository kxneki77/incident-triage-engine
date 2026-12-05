"""Correlate anomalies: link signal clusters into an incident chain and order its timeline.

Clusters are linked when they (a) share a trace or request ID, (b) one's text names the
other's service, or (c) come from the same service within `SAME_SERVICE_WINDOW_S` seconds.
The connected component with the highest total score (boosted when it contains the
operator's affected service) is the primary incident; clusters outside it are set aside as
red herrings. The chain's earliest cluster is recorded; `offline.offline_root` decides the cause.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from triage.ingest import as_utc
from triage.noise import Cluster
from triage.schema import TimelineEvent, UserContext

SAME_SERVICE_WINDOW_S = 300
AFFECTED_SERVICE_BOOST = 1.5
_EVENT_CHARS = 240
_NEVER = datetime.max.replace(tzinfo=UTC)


@dataclass(frozen=True)
class Link:
    """Why two clusters belong to the same incident."""

    source: str
    target: str
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class Correlation:
    """The primary incident chain, its earliest cluster, the links used and the clusters set aside.

    `earliest` is only the first cluster in time; it is not necessarily the cause. The offline
    root is chosen by `offline.offline_root`, the AI's by the AI.
    """

    chain: tuple[Cluster, ...]
    earliest: Cluster | None
    links: tuple[Link, ...]
    unlinked: tuple[Cluster, ...]

    @property
    def services(self) -> list[str]:
        """Services in the chain, in order of first appearance."""
        return list(dict.fromkeys(cluster.service for cluster in self.chain))


def first_seen(cluster: Cluster) -> tuple[datetime, int]:
    """Sort key: a cluster's first timestamp (missing times sort last), then its first log line."""
    return as_utc(cluster.first.timestamp) or _NEVER, cluster.first.line_start


def _text(cluster: Cluster) -> str:
    """Everything a cluster says: template, first message and stack trace."""
    return " ".join([cluster.template, cluster.first.message, *cluster.stack])


def mentions(text: str, service: str) -> bool:
    """True when `text` names `service` as a whole word (hyphens count as part of the name)."""
    return bool(re.search(rf"(?<![\w-]){re.escape(service)}(?![\w-])", text))


def _within_window(left: Cluster, right: Cluster) -> bool:
    """True when two clusters' time spans are no more than the window apart."""
    left_start, left_end = as_utc(left.first.timestamp), as_utc(left.last.timestamp)
    right_start, right_end = as_utc(right.first.timestamp), as_utc(right.last.timestamp)
    if left_start is None or left_end is None or right_start is None or right_end is None:
        return False
    gap = max(left_start, right_start) - min(left_end, right_end)
    return gap.total_seconds() <= SAME_SERVICE_WINDOW_S


def link_reasons(left: Cluster, right: Cluster) -> tuple[str, ...]:
    """Every reason two clusters are linked: shared trace, service mention, same service in time."""
    reasons: list[str] = []
    if left.trace_ids & right.trace_ids:
        reasons.append("shared trace IDs")
    named = left.service != right.service and "unknown" not in (left.service, right.service)
    if named and (mentions(_text(left), right.service) or mentions(_text(right), left.service)):
        reasons.append("service mention")
    if left.service == right.service and _within_window(left, right):
        reasons.append(f"same service within {SAME_SERVICE_WINDOW_S}s")
    return tuple(reasons)


def _components(clusters: Sequence[Cluster], links: Sequence[Link]) -> list[list[Cluster]]:
    """Group clusters into connected components with union-find; order is deterministic."""
    parent = {cluster.cluster_id: cluster.cluster_id for cluster in clusters}

    def find(node: str) -> str:
        """Return the root of `node`, halving the path on the way up."""
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    for link in links:
        parent[find(link.source)] = find(link.target)
    groups: dict[str, list[Cluster]] = {}
    for cluster in clusters:
        groups.setdefault(find(cluster.cluster_id), []).append(cluster)
    return [sorted(group, key=first_seen) for group in groups.values()]


def _weight(component: Sequence[Cluster], affected_service: str | None) -> float:
    """Total score of a component, boosted when it contains the operator's affected service."""
    total = sum(cluster.score for cluster in component)
    if affected_service and any(cluster.service == affected_service for cluster in component):
        total *= AFFECTED_SERVICE_BOOST
    return total


def correlate(signal: Sequence[Cluster], context: UserContext) -> Correlation:
    """Link signal clusters and pick the primary incident chain and its earliest cluster."""
    if not signal:
        return Correlation(chain=(), earliest=None, links=(), unlinked=())
    links = [
        Link(left.cluster_id, right.cluster_id, reasons)
        for position, left in enumerate(signal)
        for right in signal[position + 1 :]
        if (reasons := link_reasons(left, right))
    ]
    components = _components(signal, links)
    primary = max(components, key=lambda group: (_weight(group, context.affected_service), -first_seen(group[0])[1]))
    chain_ids = {cluster.cluster_id for cluster in primary}
    return Correlation(
        chain=tuple(primary),
        earliest=primary[0],
        links=tuple(link for link in links if link.source in chain_ids),
        unlinked=tuple(cluster for cluster in sorted(signal, key=first_seen) if cluster.cluster_id not in chain_ids),
    )


def build_timeline(correlation: Correlation) -> list[TimelineEvent]:
    """One event per chain cluster at its first occurrence, in time order, citing the log line."""
    return [
        TimelineEvent(
            timestamp=cluster.first.ts_text,
            cluster_id=cluster.cluster_id,
            service=cluster.service,
            level=cluster.level,
            event=cluster.first.message[:_EVENT_CHARS],
            log_line=cluster.first.line_start,
        )
        for cluster in correlation.chain
    ]
