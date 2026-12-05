"""Isolate critical signal from background log spam.

Template mining masks the parts of a message that vary (IDs, IPs, numbers, durations) so
that ten thousand health checks collapse into one template with a count. Each template
becomes a cluster with a score from severity, stack traces and failure words. Clusters at
ERROR or above, carrying a stack trace, or recording a change (a deploy or config rollout)
are signal; everything else is counted as noise.
"""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass, field

from triage.ingest import LogRecord
from triage.schema import Level, NoiseStats

_MASKS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "<uuid>"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b"), "<ip>"),
    (re.compile(r"\b(?:trace|req|request|span|txn|order|user|session)[_-]?(?:id)?[=:]\s*[\w-]+", re.I), "<id>"),
    (re.compile(r"\b[0-9a-f]{12,}\b", re.I), "<hex>"),
    # Starts only where a run of name characters starts, with a bounded prefix: linear on `a-a-a-...`.
    (re.compile(r"(?<![\w-])[a-z][\w-]{0,62}-[a-z0-9]{8,10}-[a-z0-9]{5}\b"), "<pod>"),
    (re.compile(r"\b\d+(?:\.\d+)?(?:ms|s|m|h|kb|mb|gb|b|%)\b", re.I), "<num>"),
    (re.compile(r"\b\d+(?:\.\d+)?\b"), "<num>"),
    (re.compile(r"/[\w.-]*\d[\w.-]*"), "/<path>"),
)
_FAILURE_WORDS = re.compile(
    r"(?i)\b(exception|error|failed|failure|refused|expired|exhausted|timed? ?out|unavailable|"
    r"oomkilled|out of memory|panic|crash\w*|denied|unreachable|deadlock|corrupt\w*)\b"
)
_CHANGE_WORDS = re.compile(
    r"(?i)\b(rolled out|deployed|released|rollout of|config(?:map)? change|migration applied|"
    r"feature flag \w+ (?:enabled|disabled))\b"
)
_SEVERITY_WEIGHT: dict[Level, float] = {
    "DEBUG": 0.0,
    "INFO": 1.0,
    "UNKNOWN": 1.0,
    "WARN": 10.0,
    "ERROR": 50.0,
    "FATAL": 100.0,
}
_STACK_BONUS = 20.0  # a stack trace is strong evidence of a real failure
_FAILURE_WORD_BONUS = 10.0  # "timeout", "refused", "exhausted" and similar words
_CHANGE_BONUS = 15.0  # deploys and config changes often explain what follows
_REPEAT_WEIGHT = 5.0  # repetition counts on a log scale, so spam cannot outweigh severity
SIGNAL_LEVELS: frozenset[Level] = frozenset({"ERROR", "FATAL"})


def mentions_failure(text: str) -> bool:
    """True when `text` holds a failure word: error, failed, refused, timed out, OOMKilled, panic, ..."""
    return bool(_FAILURE_WORDS.search(text))


def to_template(message: str) -> str:
    """Mask the variable parts of a message so repeated events share one template."""
    for pattern, token in _MASKS:
        message = pattern.sub(token, message)
    return re.sub(r"\s+", " ", message).strip()


@dataclass
class Cluster:
    """Records that share (level, service, template), with the stats the report needs."""

    cluster_id: str
    template: str
    level: Level
    service: str
    records: list[LogRecord] = field(default_factory=list)
    score: float = 0.0

    @property
    def count(self) -> int:
        """How many times this template occurred."""
        return len(self.records)

    @property
    def first(self) -> LogRecord:
        """The earliest record in log order."""
        return self.records[0]

    @property
    def last(self) -> LogRecord:
        """The latest record in log order."""
        return self.records[-1]

    @property
    def stack(self) -> list[str]:
        """The first stack trace attached to any record, kept whole."""
        return next((record.stack for record in self.records if record.stack), [])

    @property
    def trace_ids(self) -> set[str]:
        """Every trace or request ID seen in this cluster."""
        return {record.trace_id for record in self.records if record.trace_id}

    @property
    def is_change(self) -> bool:
        """True when the cluster records a deploy, release or configuration change."""
        return bool(_CHANGE_WORDS.search(self.template))

    @property
    def is_signal(self) -> bool:
        """True for ERROR/FATAL clusters, clusters with a stack trace, and change events."""
        return self.level in SIGNAL_LEVELS or bool(self.stack) or self.is_change


def score_cluster(cluster: Cluster) -> float:
    """Score by severity, stack trace and failure words; repetition adds only log-scale weight."""
    score = _SEVERITY_WEIGHT[cluster.level]
    if cluster.stack:
        score += _STACK_BONUS
    if _FAILURE_WORDS.search(cluster.template):
        score += _FAILURE_WORD_BONUS
    if cluster.is_change:
        score += _CHANGE_BONUS
    return round(score + _REPEAT_WEIGHT * math.log10(cluster.count + 1), 3)


def _cluster_id(level: str, service: str, template: str) -> str:
    """Stable short ID derived from the cluster key, so reruns produce the same IDs."""
    digest = hashlib.sha256(f"{level}|{service}|{template}".encode()).hexdigest()
    return f"C-{digest[:8]}"


def cluster_records(records: list[LogRecord]) -> list[Cluster]:
    """Group records by (level, service, template) in one pass, in first-seen order."""
    clusters: dict[tuple[str, str, str], Cluster] = {}
    for record in records:
        template = to_template(record.message)
        key = (record.level, record.service, template)
        cluster = clusters.get(key)
        if cluster is None:
            cluster = Cluster(_cluster_id(*key), template, record.level, record.service)
            clusters[key] = cluster
        cluster.records.append(record)
    for cluster in clusters.values():
        cluster.score = score_cluster(cluster)
    return list(clusters.values())


def filter_noise(records: list[LogRecord], total_lines: int, limit: int) -> tuple[list[Cluster], NoiseStats]:
    """Return the top `limit` signal clusters by score, plus noise statistics.

    Signal is ERROR/FATAL, a stack trace or a change event; when the logs hold none, WARN clusters
    that mention a failure.
    """
    clusters = cluster_records(records)
    candidates = [cluster for cluster in clusters if cluster.is_signal]
    if not candidates:
        # A failure logged only at WARN ("Connection is not available", "504") is still an incident:
        # with no ERROR, FATAL, stack trace or change event, WARN clusters that name a failure are
        # the signal, so the report never reads as an all-clear.
        candidates = [cluster for cluster in clusters if cluster.level == "WARN" and mentions_failure(cluster.template)]
    signal = sorted(candidates, key=lambda cluster: (-cluster.score, cluster.first.line_start))[:limit]
    signal_records = sum(cluster.count for cluster in signal)
    stats = NoiseStats(
        total_lines=total_lines,
        records=len(records),
        clusters=len(clusters),
        signal_clusters=len(signal),
        noise_records_removed=len(records) - signal_records,
        noise_ratio=round(1 - signal_records / len(records), 4) if records else 0.0,
    )
    return signal, stats
