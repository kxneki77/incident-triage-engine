"""Noise filtering: spam collapses into templates and only the planted signal survives."""

from __future__ import annotations

from samples.generate import COMMITTED_LINES, SCENARIOS, Scenario, generate, sample_index
from triage.config import MAX_SIGNAL_CLUSTERS
from triage.ingest import parse_logs
from triage.noise import cluster_records, filter_noise, to_template


def _planted_signal_count(scenario: Scenario) -> int:
    """Signal events a scenario plants: errors, stack traces and change events (not the WARN)."""
    return sum(1 for event in scenario.events if event.level == "ERROR" or event.stack or "Rolled out" in event.message)


def test_template_masks_variable_parts() -> None:
    first = to_template("GET /api/orders/123 200 12ms trace=ab12cd34ef from 10.0.0.1:443")
    second = to_template("GET /api/orders/987 200 7ms trace=ffeeddcc11 from 10.9.8.7:8080")
    assert first == second


def test_repeats_collapse_into_one_cluster_with_a_count() -> None:
    text = "".join(f"2026-12-05T02:00:{i:02d}Z ERROR [svc] timeout after {i}ms trace=t{i:08d}\n" for i in range(30))
    clusters = cluster_records(parse_logs(text))
    assert len(clusters) == 1 and clusters[0].count == 30


def test_stress_log_keeps_exactly_the_planted_clusters(scenario: Scenario, stress_logs: dict[str, str]) -> None:
    """10,000 lines of spam around a few real events: only those events remain as signal."""
    records = parse_logs(stress_logs[scenario.name])
    signal, stats = filter_noise(records, 10_000, MAX_SIGNAL_CLUSTERS)
    assert len(signal) == _planted_signal_count(scenario)
    assert stats.noise_ratio > 0.97
    assert stats.total_lines == 10_000


def test_stress_and_committed_logs_agree_on_signal() -> None:
    """The committed 250-line sample and its 10,000-line version yield the same signal templates."""
    for scenario in SCENARIOS:
        small, _ = filter_noise(parse_logs(generate(scenario, COMMITTED_LINES)), COMMITTED_LINES, MAX_SIGNAL_CLUSTERS)
        large, _ = filter_noise(parse_logs(generate(scenario, 10_000)), 10_000, MAX_SIGNAL_CLUSTERS)
        assert {c.template for c in small} == {c.template for c in large}


def test_stack_trace_kept_whole_in_cluster() -> None:
    scenario = next(s for s in SCENARIOS if s.name == "oom-memory-leak")
    signal, _ = filter_noise(parse_logs(generate(scenario)), COMMITTED_LINES, MAX_SIGNAL_CLUSTERS)
    oom = next(c for c in signal if c.stack)
    assert oom.stack[0] == "java.lang.OutOfMemoryError: Java heap space"


def test_signal_is_ranked_by_score() -> None:
    signal, _ = filter_noise(parse_logs(generate(SCENARIOS[0])), COMMITTED_LINES, MAX_SIGNAL_CLUSTERS)
    scores = [cluster.score for cluster in signal]
    assert scores == sorted(scores, reverse=True)


def test_empty_input_has_zero_noise_ratio() -> None:
    signal, stats = filter_noise([], 0, MAX_SIGNAL_CLUSTERS)
    assert signal == [] and stats.noise_ratio == 0.0


def test_committed_samples_match_the_generator() -> None:
    """The committed logs are reproducible from the fixed seed, byte for byte."""
    from tests.conftest import SAMPLES_DIR

    for scenario in SCENARIOS:
        committed = (SAMPLES_DIR / f"{scenario.name}.log").read_text(encoding="utf-8")
        assert committed == generate(scenario)
        assert len(committed.splitlines()) < 300
    assert (SAMPLES_DIR / "index.json").read_text(encoding="utf-8") == sample_index()
