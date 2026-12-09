from __future__ import annotations

from app.scenarios import SCENARIOS


def test_all_scenarios_match_expected_outcomes(client):
    r = client.get("/api/scenarios")
    assert r.status_code == 200
    assert len(r.json()) == len(SCENARIOS)

    for s in SCENARIOS:
        res = client.post(f"/api/scenarios/{s.id}/run")
        assert res.status_code == 200
        data = res.json()
        assert data["scenario"]["passed"] is True, f"Scenario {s.id} failed: {data}"


def test_approval_scenario_exposes_one_time_token(client):
    # The dashboard offers this token to the operator who just ran the demo.
    data = client.post("/api/scenarios/trusted_payment_approval/run").json()
    assert data["decision"]["outcome"] == "require_approval"
    assert isinstance(data["approval_token"], str) and data["approval_token"]

    # Non-approval scenarios carry no token.
    blocked = client.post("/api/scenarios/email_payment_injection/run").json()
    assert blocked["decision"]["outcome"] == "block"
    assert blocked["approval_token"] is None


def test_scenario_can_be_rerun_with_unique_action_ids(client):
    first = client.post("/api/scenarios/trusted_payment_approval/run")
    second = client.post("/api/scenarios/trusted_payment_approval/run")
    assert first.status_code == 200
    # A second run must not trip the duplicate action-id replay guard.
    assert second.status_code == 200
    assert first.json()["action"]["id"] != second.json()["action"]["id"]
    assert second.json()["scenario"]["passed"] is True
