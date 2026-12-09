from __future__ import annotations

from app import audit


def test_empty_chain_is_valid(client):
    body = client.get("/api/v1/audit/verify").json()
    assert body == {"valid": True, "first_bad_id": None, "checked": 0}


def test_chain_is_valid_after_events(client):
    for i in range(3):
        r = client.post(
            "/api/v1/ingest",
            json={"id": f"chain_{i}", "source": "user", "trust": "trusted", "text": "hello"},
        )
        assert r.status_code == 200

    body = client.get("/api/v1/audit/verify").json()
    assert body["valid"] is True
    assert body["first_bad_id"] is None
    assert body["checked"] >= 3


def test_tampered_payload_is_detected(client):
    for i in range(2):
        assert (
            client.post(
                "/api/v1/ingest",
                json={"id": f"tamper_{i}", "source": "user", "trust": "trusted", "text": "hello"},
            ).status_code
            == 200
        )

    conn = audit._connect()
    try:
        row = conn.execute("SELECT id FROM events ORDER BY id ASC LIMIT 1").fetchone()
        bad_id = int(row["id"])
        conn.execute("UPDATE events SET payload_json = ? WHERE id = ?", ('{"tampered": true}', bad_id))
        conn.commit()
    finally:
        audit._release(conn)

    body = client.get("/api/v1/audit/verify").json()
    assert body["valid"] is False
    assert body["first_bad_id"] == bad_id


def test_legacy_rows_are_backfilled_on_migration(client, tmp_path, monkeypatch):
    # Simulate a database written before the hash chain existed.
    path = tmp_path / "legacy.db"
    monkeypatch.setenv("AGENTSHIELD_DB", str(path))
    audit.close_thread_connection()
    conn = audit._connect()
    try:
        conn.execute(
            "CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, "
            "kind TEXT NOT NULL, payload_json TEXT NOT NULL)"
        )
        conn.execute(
            "INSERT INTO events (ts, kind, payload_json) VALUES (?, ?, ?)",
            ("2024-01-01T00:00:00+00:00", "legacy", '{"ok": true}'),
        )
        conn.commit()
    finally:
        audit._release(conn)

    audit.init_db()
    body = audit.verify_chain()
    assert body["valid"] is True
    assert body["checked"] == 1

    conn = audit._connect()
    try:
        row = conn.execute("SELECT prev_hash, hash FROM events").fetchone()
    finally:
        audit._release(conn)
    assert row["prev_hash"] == "0" * 64
    assert len(row["hash"]) == 64

    audit.close_thread_connection()
