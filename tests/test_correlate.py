"""Correlation: linked clusters form the incident chain, red herrings stay out, the timeline is ordered."""

from __future__ import annotations

from samples.generate import SCENARIOS, Scenario, generate
from triage.config import MAX_SIGNAL_CLUSTERS
from triage.correlate import build_timeline, correlate, link_reasons
from triage.ingest import parse_logs
from triage.noise import Cluster, filter_noise
from triage.offline import offline_root
from triage.schema import UserContext


def _signal(text: str) -> list[Cluster]:
    clusters, _ = filter_noise(parse_logs(text), len(text.splitlines()), MAX_SIGNAL_CLUSTERS)
    return clusters


def test_red_herring_is_never_in_the_chain(scenario: Scenario) -> None:
    correlation = correlate(_signal(generate(scenario)), UserContext())
    herring = scenario.events[0].service
    assert herring not in correlation.services
    assert [cluster.service for cluster in correlation.unlinked] == [herring]
    assert correlation.earliest is not None and correlation.earliest.service != herring


def test_db_pool_chain_links_gateway_and_orders_api_by_trace_and_mention() -> None:
    correlation = correlate(_signal(generate(SCENARIOS[0])), UserContext())
    assert correlation.services == ["api-gateway", "orders-api"]
    assert correlation.links[0].reasons == ("shared trace IDs", "service mention")
    assert correlation.earliest is not None and correlation.earliest.service == "api-gateway"
    assert not correlation.earliest.stack
    root = offline_root(correlation)
    assert root is not None and root.service == "orders-api" and root.stack


def test_a_change_event_stays_the_root_without_a_stack_trace() -> None:
    correlation = correlate(_signal(generate(SCENARIOS[3])), UserContext())
    assert correlation.earliest is not None and not correlation.earliest.stack
    assert offline_root(correlation) is correlation.earliest


def test_change_event_joins_the_chain_by_service_mention() -> None:
    correlation = correlate(_signal(generate(SCENARIOS[3])), UserContext())
    assert correlation.services == ["deployer", "inventory-service", "api-gateway"]
    assert correlation.earliest is not None and correlation.earliest.is_change


def test_timeline_is_one_event_per_chain_cluster_in_time_order() -> None:
    correlation = correlate(_signal(generate(SCENARIOS[1])), UserContext())
    events = build_timeline(correlation)
    assert [event.service for event in events] == ["payments-worker", "kubelet", "kubelet"]
    assert [event.log_line for event in events] == sorted(event.log_line for event in events)
    assert events[0].timestamp == "2026-12-05T02:13:40.000Z"


def test_affected_service_from_context_picks_the_component() -> None:
    text = (
        "2026-12-05T02:00:00Z ERROR [alpha] disk write failed on volume data-1\n"
        "2026-12-05T02:00:01Z ERROR [beta] queue consumer crashed with exit code 3\n"
    )
    signal = _signal(text)
    assert correlate(signal, UserContext()).services == ["alpha"]
    assert correlate(signal, UserContext(affected_service="beta")).services == ["beta"]


def test_same_service_links_only_within_the_window() -> None:
    near = _signal(
        "2026-12-05T02:00:00Z ERROR [svc] cache rebuild failed\n2026-12-05T02:04:00Z ERROR [svc] index flush failed\n"
    )
    far = _signal(
        "2026-12-05T02:00:00Z ERROR [svc] cache rebuild failed\n2026-12-05T03:00:00Z ERROR [svc] index flush failed\n"
    )
    untimed = _signal(
        '{"level": "error", "service": "svc", "msg": "cache rebuild failed"}\n'
        '{"level": "error", "service": "svc", "msg": "index flush failed"}\n'
    )
    assert link_reasons(*near) == ("same service within 300s",)
    assert link_reasons(*far) == ()
    assert link_reasons(*untimed) == ()


def test_no_signal_gives_an_empty_correlation() -> None:
    correlation = correlate([], UserContext())
    assert (
        correlation.earliest is None
        and offline_root(correlation) is None
        and correlation.chain == ()
        and build_timeline(correlation) == []
    )
