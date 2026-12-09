from __future__ import annotations

from app import audit

ITEM = {"id": "agent_item", "source": "user", "trust": "trusted", "text": "hello"}


def test_legacy_key_is_admin_and_events_record_agent_id(client):
    assert client.post("/api/v1/ingest", json=ITEM).status_code == 200

    events = client.get("/api/v1/events?limit=10").json()["items"]
    ingest = next(e for e in events if e["kind"] == "ingest")
    assert ingest["payload"]["agent_id"] == "legacy"


def test_scoped_agent_key_is_enforced(client):
    create = client.post(
        "/api/v1/agents",
        json={"id": "ingestor", "name": "Ingest bot", "scopes": ["ingest"]},
    )
    assert create.status_code == 201, create.text
    body = create.json()
    key = body["api_key"]
    assert key.startswith("ask_")
    assert body["scopes"] == ["ingest"]
    headers = {"X-API-Key": key}

    assert client.post("/api/v1/ingest", headers=headers, json=ITEM).status_code == 200

    # Out-of-scope calls are rejected, not silently treated as admin.
    assert (
        client.post(
            "/api/v1/action",
            headers=headers,
            json={"id": "a1", "tool": "read_file", "params": {"path": "x"}, "origin_ids": []},
        ).status_code
        == 403
    )
    assert client.get("/api/v1/events", headers=headers).status_code == 403
    assert client.post("/api/v1/agents", headers=headers, json={"id": "x"}).status_code == 403

    events = client.get("/api/v1/events?limit=20").json()["items"]
    assert any(e["payload"].get("agent_id") == "ingestor" for e in events)


def test_agent_key_is_hashed_at_rest(client):
    create = client.post("/api/v1/agents", json={"id": "hashed", "scopes": ["action"]})
    assert create.status_code == 201
    key = create.json()["api_key"]

    conn = audit._connect()
    try:
        row = conn.execute("SELECT key_lookup, key_hash FROM agents WHERE id = ?", ("hashed",)).fetchone()
    finally:
        audit._release(conn)
    assert row is not None
    assert key not in row["key_hash"]
    assert key not in row["key_lookup"]
    assert row["key_hash"].startswith("pbkdf2_sha256$")


def test_revoked_and_duplicate_agents(client):
    create = client.post("/api/v1/agents", json={"id": "revoked", "scopes": ["action"]})
    assert create.status_code == 201
    key = create.json()["api_key"]

    # Duplicate id is a conflict.
    assert client.post("/api/v1/agents", json={"id": "revoked", "scopes": ["action"]}).status_code == 409

    assert client.delete("/api/v1/agents/revoked").status_code == 200
    assert client.get("/api/v1/policy", headers={"X-API-Key": key}).status_code == 401
    assert client.delete("/api/v1/agents/revoked").status_code == 404


def test_unknown_scope_rejected(client):
    r = client.post("/api/v1/agents", json={"id": "bad", "scopes": ["nope"]})
    assert r.status_code == 400
