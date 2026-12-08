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
