"""Retrieve runbook steps for a signal cluster with hand-written BM25 (the R in RAG).

A step's document is its runbook title, the runbook's `symptoms:` (counted twice, as a
boost), its section, action and command. The query is the cluster's template, a sample
message, the first two stack-trace lines and the service name. Every score comes with the
terms that produced it, so the report can explain why a step was retrieved.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from functools import lru_cache

from triage.noise import Cluster
from triage.runbooks import RunbookIndex, RunbookStep

K1 = 1.5
B = 0.75
SYMPTOM_BOOST = 2
MATCH_THRESHOLD = 10.0
"""Below this best-step score no runbook matches and the incident is escalated (tuned: real
matches on the samples score 13 or more, unrelated errors about 5)."""

_STOPWORDS = frozenset(
    {
        *("a", "an", "and", "are", "as", "at", "be", "been", "by", "for", "from", "has", "have", "if", "in"),
        *("into", "is", "it", "its", "of", "on", "or", "out", "that", "the", "then", "this", "to", "was"),
        *("were", "when", "with", "after", "before", "until", "than", "not", "no", "all", "any"),
    }
)
_MASK_TOKENS = frozenset({"num", "id", "ip", "hex", "pod", "path", "uuid"})
_DROPPED = _STOPWORDS | _MASK_TOKENS
_CAMEL_LOWER_UPPER = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_CAMEL_ACRONYM = re.compile(r"(?<=[A-Z])(?=[A-Z][a-z])")
_WORD = re.compile(r"[a-z0-9]+")


@dataclass(frozen=True)
class ScoredStep:
    """A runbook step with its BM25 score for one query and the terms that matched."""

    step: RunbookStep
    score: float
    matched_terms: tuple[str, ...]


@dataclass(frozen=True)
class RunbookMatch:
    """The runbook chosen for a cluster: its best step score and that step's matched terms."""

    name: str
    score: float
    matched_terms: tuple[str, ...]


def tokenize(text: str) -> list[str]:
    """Lowercase, split CamelCase and punctuation; drop stopwords, mask tokens and 1-2 digit numbers."""
    text = _CAMEL_ACRONYM.sub(" ", _CAMEL_LOWER_UPPER.sub(" ", text))
    return [
        token
        for token in _WORD.findall(text.lower())
        if len(token) > 1 and token not in _DROPPED and not (token.isdigit() and len(token) < 3)
    ]


def step_terms(step: RunbookStep) -> list[str]:
    """The terms of a step's document, with the runbook's symptoms counted twice."""
    symptoms = tokenize(" ".join(step.symptoms)) * SYMPTOM_BOOST
    return [
        *tokenize(step.title),
        *symptoms,
        *tokenize(step.section),
        *tokenize(step.action),
        *tokenize(step.command or ""),
    ]


def cluster_terms(cluster: Cluster) -> list[str]:
    """The query terms for a cluster: template, sample message, first 2 stack lines, service."""
    parts = [cluster.template, cluster.first.message, *cluster.stack[:2], cluster.service]
    return tokenize(" ".join(parts))


class Bm25:
    """Okapi BM25 over runbook steps (k1 = 1.5, b = 0.75), built once per runbook index."""

    def __init__(self, steps: Sequence[RunbookStep]) -> None:
        """Count term frequencies, document lengths and document frequencies for `steps`."""
        self.steps = tuple(steps)
        self._tf = [Counter(step_terms(step)) for step in self.steps]
        self._length = [sum(counts.values()) for counts in self._tf]
        self._average = (sum(self._length) / len(self._length)) if self._length else 1.0
        document_frequency = Counter(term for counts in self._tf for term in counts)
        total = len(self.steps)
        self._idf = {
            term: math.log(1 + (total - freq + 0.5) / (freq + 0.5)) for term, freq in document_frequency.items()
        }

    def score(self, query: Iterable[str]) -> list[ScoredStep]:
        """Score every step against the unique query terms; best first, ties in runbook order."""
        terms = sorted(set(query))
        scored: list[tuple[float, int, ScoredStep]] = []
        for position, step in enumerate(self.steps):
            counts = self._tf[position]
            matched = tuple(term for term in terms if term in counts)
            norm = K1 * (1 - B + B * self._length[position] / self._average)
            total = sum(self._idf[term] * counts[term] * (K1 + 1) / (counts[term] + norm) for term in matched)
            scored.append((-round(total, 4), position, ScoredStep(step, round(total, 4), matched)))
        return [item for _, _, item in sorted(scored, key=lambda entry: (entry[0], entry[1]))]


@lru_cache(maxsize=8)
def bm25_for(steps: tuple[RunbookStep, ...]) -> Bm25:
    """Return the BM25 model for these steps, built once and cached."""
    return Bm25(steps)


def retrieve(index: RunbookIndex, cluster: Cluster) -> list[ScoredStep]:
    """Score every usable runbook step for one cluster, best first (zero scores included)."""
    return bm25_for(index.steps).score(cluster_terms(cluster))


def best_runbook(scored: Sequence[ScoredStep], threshold: float = MATCH_THRESHOLD) -> RunbookMatch | None:
    """Pick the runbook whose best step scores highest; None when nothing reaches `threshold`."""
    if not scored or scored[0].score < threshold:
        return None
    top = scored[0]
    return RunbookMatch(top.step.runbook, top.score, top.matched_terms)


def candidate_steps(index: RunbookIndex, clusters: Sequence[Cluster], limit: int) -> list[ScoredStep]:
    """The steps worth showing the AI: each step's best positive score over `clusters`, top `limit`."""
    best: dict[str, ScoredStep] = {}
    for cluster in clusters:
        for item in retrieve(index, cluster):
            current = best.get(item.step.step_id)
            if item.score > 0 and (current is None or item.score > current.score):
                best[item.step.step_id] = item
    order = {step.step_id: position for position, step in enumerate(index.steps)}
    ranked = sorted(best.values(), key=lambda item: (-item.score, order[item.step.step_id]))
    return ranked[:limit]
