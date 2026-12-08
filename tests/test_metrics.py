from __future__ import annotations

from collections import Counter

SCENARIOS = [
    "email_payment_injection",
    "web_canary_exfil",
    "doc_secret_exfil",
]


def _event_items(client) -> list[dict]:
    body = client.get("/api/events?limit=500").json()
    return body["items"] if isinstance(body, dict) else body


def _expected_counts(items: list[dict]) -> tuple[dict, dict]:
    kinds = Counter(item["kind"] for item in items)
    outcomes = Counter(
        item["payload"]["outcome"]
        for item in items
        if item["kind"] == "action_check" and item["payload"].get("outcome")
    )
    return dict(kinds), dict(outcomes)


def test_metrics_counts_match_events_after_three_scenarios(client):
    for scenario_id in SCENARIOS:
        r = client.post(f"/api/v1/scenarios/{scenario_id}/run")
        assert r.status_code == 200, r.text

    body = client.get("/api/v1/metrics").json()

    expected_kinds, expected_outcomes = _expected_counts(_event_items(client))
    assert body["events_by_kind"] == expected_kinds
    assert body["actions_by_outcome"] == expected_outcomes
    assert expected_kinds.get("action_check", 0) == 3


def test_metrics_latency_and_uptime_shape(client):
    body = client.get("/api/v1/metrics").json()

    assert body["uptime_seconds"] >= 0
    assert body["requests"] >= 1
    assert body["latency_ms"]["p50"] >= 0
    assert body["latency_ms"]["p95"] >= body["latency_ms"]["p50"]
