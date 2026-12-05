"""BM25 retrieval: the right runbook ranks first for each root signal, with the terms that matched."""

from __future__ import annotations

from samples.generate import SCENARIOS, Scenario, generate
from tests.conftest import RUNBOOK_DIR
from triage.config import MAX_SIGNAL_CLUSTERS
from triage.ingest import parse_logs
from triage.noise import Cluster, filter_noise
from triage.retrieval import (
    MATCH_THRESHOLD,
    best_runbook,
    bm25_for,
    candidate_steps,
    cluster_terms,
    retrieve,
    step_terms,
    tokenize,
)
from triage.runbooks import load_index


def _signal(scenario: Scenario) -> list[Cluster]:
    clusters, _ = filter_noise(parse_logs(generate(scenario)), 250, MAX_SIGNAL_CLUSTERS)
    return clusters


def _cluster_with(scenario: Scenario, text: str) -> Cluster:
    return next(cluster for cluster in _signal(scenario) if text in cluster.template)


def test_tokenizer_splits_camel_case_and_drops_noise() -> None:
    tokens = tokenize("HikariPool timed out after <num> on 10.0.0.1 SQLTransientConnectionException <id> 504")
    assert tokens == ["hikari", "pool", "timed", "sql", "transient", "connection", "exception", "504"]


def test_symptoms_are_counted_twice() -> None:
    """'transient' appears once, only in the symptoms (SQLTransientConnectionException): it counts twice."""
    step = load_index(RUNBOOK_DIR).get("db-connection-pool#remediate-2")
    assert step is not None and step_terms(step).count("transient") == 2


def test_query_uses_template_sample_stack_and_service() -> None:
    oom = _cluster_with(SCENARIOS[1], "Unhandled exception")
    terms = cluster_terms(oom)
    assert {"heap", "space", "memory", "payments", "worker"} <= set(terms)


def test_each_root_signal_retrieves_its_runbook_with_matched_terms() -> None:
    index = load_index(RUNBOOK_DIR)
    cases = {
        "db-pool-exhaustion": ("HikariPool", "db-connection-pool"),
        "oom-memory-leak": ("Unhandled exception", "memory-leak-oomkilled"),
        "tls-cert-expired": ("x509", "tls-certificate-expiry"),
        "bad-deploy-config": ("Rolled out", "bad-deploy-rollback"),
    }
    for scenario in SCENARIOS:
        text, runbook = cases[scenario.name]
        cluster = _cluster_with(scenario, text)
        match = best_runbook(retrieve(index, cluster))
        assert match is not None and match.name == runbook
        assert match.score >= MATCH_THRESHOLD
        assert set(match.matched_terms) <= set(cluster_terms(cluster))


def test_gateway_symptom_retrieves_the_decoy() -> None:
    """The gateway 504s match the decoy runbook: this is why the offline root choice matters."""
    cluster = _cluster_with(SCENARIOS[0], "upstream request timeout")
    match = best_runbook(retrieve(load_index(RUNBOOK_DIR), cluster))
    assert match is not None and match.name == "gateway-timeouts"
    assert {"504", "upstream", "timeout"} <= set(match.matched_terms)


def test_red_herrings_do_not_reach_the_threshold() -> None:
    index = load_index(RUNBOOK_DIR)
    for scenario in SCENARIOS:
        herring = next(cluster for cluster in _signal(scenario) if cluster.service == scenario.events[0].service)
        assert best_runbook(retrieve(index, herring)) is None


def test_scores_are_sorted_and_empty_input_has_no_match() -> None:
    scored = retrieve(load_index(RUNBOOK_DIR), _signal(SCENARIOS[2])[0])
    scores = [item.score for item in scored]
    assert scores == sorted(scores, reverse=True)
    assert best_runbook([]) is None


def test_candidates_are_positive_unique_and_capped() -> None:
    index = load_index(RUNBOOK_DIR)
    candidates = candidate_steps(index, _signal(SCENARIOS[0]), limit=5)
    assert len(candidates) == 5
    assert all(item.score > 0 for item in candidates)
    assert len({item.step.step_id for item in candidates}) == 5
    assert [item.score for item in candidates] == sorted((item.score for item in candidates), reverse=True)


def test_bm25_model_is_built_once() -> None:
    steps = load_index(RUNBOOK_DIR).steps
    assert bm25_for(steps) is bm25_for(steps)
