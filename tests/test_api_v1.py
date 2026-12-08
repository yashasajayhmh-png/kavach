from __future__ import annotations


def test_v1_health_alias(client):
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_v1_scan_matches_legacy_alias(client):
    legacy = client.post("/api/scan", json={"text": "hello"})
    v1 = client.post("/api/v1/scan", json={"text": "hello"})
    assert legacy.status_code == v1.status_code == 200
    assert legacy.json() == v1.json()


def test_request_id_is_generated_and_echoed(client):
    echoed = client.get("/api/v1/policy", headers={"X-Request-ID": "req-test-123"})
    assert echoed.status_code == 200
    assert echoed.headers["X-Request-ID"] == "req-test-123"

    generated = client.get("/api/v1/policy")
    assert generated.status_code == 200
    assert generated.headers.get("X-Request-ID")


def test_v1_typed_response_shapes(client):
    policy = client.get("/api/v1/policy")
    assert policy.status_code == 200
    assert set(policy.json()) == {
        "privileged_tools",
        "limits",
        "allowed_domains",
        "always_require_approval",
        "blocked_domains",
    }

    events = client.get("/api/v1/events?limit=2")
    assert events.status_code == 200
    body = events.json()
    assert "items" in body and "next_before_id" in body

    approvals = client.get("/api/v1/approvals")
    assert approvals.status_code == 200
    assert isinstance(approvals.json(), list)


def test_openapi_lists_v1_typed_schemas(client):
    schema = client.get("/openapi.json").json()
    assert "/api/v1/scan" in schema["paths"]
    assert "/api/scan" in schema["paths"]
    assert "EventPage" in schema["components"]["schemas"]
    assert "ApprovalRecord" in schema["components"]["schemas"]
