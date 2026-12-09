from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

_local = threading.local()
logger = logging.getLogger("agentshield.audit")

_CHAIN_GENESIS = "0" * 64
_event_lock = threading.Lock()


def _event_hash(prev_hash: str, ts: str, kind: str, payload_json: str) -> str:
    material = f"{prev_hash}\n{ts}\n{kind}\n{payload_json}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def _migrate_events_chain(conn: sqlite3.Connection) -> None:
    """Add hash-chain columns and backfill legacy rows (backward compatible)."""
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(events)").fetchall()}
    if "prev_hash" not in columns:
        conn.execute("ALTER TABLE events ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''")
    if "hash" not in columns:
        conn.execute("ALTER TABLE events ADD COLUMN hash TEXT NOT NULL DEFAULT ''")
    missing = conn.execute("SELECT COUNT(*) AS n FROM events WHERE hash = '' OR hash IS NULL").fetchone()["n"]
    if not missing:
        return
    last_hash = _CHAIN_GENESIS
    rows = conn.execute("SELECT id, ts, kind, payload_json, hash FROM events ORDER BY id ASC").fetchall()
    for row in rows:
        if row["hash"]:
            last_hash = row["hash"]
            continue
        new_hash = _event_hash(last_hash, row["ts"], row["kind"], row["payload_json"])
        conn.execute(
            "UPDATE events SET prev_hash = ?, hash = ? WHERE id = ?",
            (last_hash, new_hash, row["id"]),
        )
        last_hash = new_hash


def _db_path() -> Path:
    configured = os.environ.get("AGENTSHIELD_DB")
    if configured:
        return Path(configured)
    # Serverless platforms expose a read-only project root; only /tmp is writable.
    if os.environ.get("VERCEL"):
        # /tmp is the only writable path on serverless platforms.
        return Path("/tmp/agentshield.db")  # nosec B108
    return Path("agentshield.db")


def _connect() -> sqlite3.Connection:
    path = _db_path()
    key = str(path)
    conn = getattr(_local, "conn", None)
    if conn is not None and getattr(_local, "path", None) == key:
        return conn
    if conn is not None:
        try:
            conn.close()
        except sqlite3.Error as exc:
            logger.debug("could not close stale SQLite connection: %s", exc)
    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(key, timeout=3)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=3000")
    _local.conn = conn
    _local.path = key
    return conn


def _release(conn: sqlite3.Connection) -> None:
    """Connections are reused per thread; callers must not close them."""
    return None


def close_thread_connection() -> None:
    conn = getattr(_local, "conn", None)
    if conn is not None:
        conn.close()
        _local.conn = None
        _local.path = None


def init_db() -> None:
    conn = _connect()
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                kind TEXT NOT NULL,
                payload_json TEXT NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_kind_id ON events(kind, id)")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS approvals (
                id TEXT PRIMARY KEY,
                action_json TEXT NOT NULL,
                decision_json TEXT NOT NULL,
                user_task TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                token TEXT,
                ts TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS action_ids (
                id TEXT PRIMARY KEY,
                ts TEXT NOT NULL
            )
            """
        )
        # Origin snapshots and canary tokens are persisted so a process restart
        # does not silently drop taint provenance or leak-detection state.
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS origins (
                item_id TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                trust TEXT NOT NULL,
                scan_verdict TEXT,
                reason TEXT NOT NULL DEFAULT '',
                snapshot_json TEXT NOT NULL DEFAULT '{}',
                ts TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS canaries (
                token TEXT PRIMARY KEY,
                prefix TEXT NOT NULL DEFAULT '',
                ts TEXT NOT NULL
            )
            """
        )
        # Scoped agent credentials. Only a lookup digest and a slow hash are
        # stored; the raw API key is returned once at creation and never kept.
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS agents (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL DEFAULT '',
                scopes TEXT NOT NULL,
                key_lookup TEXT NOT NULL UNIQUE,
                key_hash TEXT NOT NULL,
                created_ts TEXT NOT NULL,
                disabled INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        _migrate_events_chain(conn)
        conn.commit()
    finally:
        _release(conn)


def log_event(kind: str, payload: Dict[str, Any]) -> int:
    conn = _connect()
    payload_json = json.dumps(payload, ensure_ascii=False)
    try:
        # Serialize hash chaining so concurrent writers cannot fork the chain.
        with _event_lock:
            row = conn.execute("SELECT hash FROM events ORDER BY id DESC LIMIT 1").fetchone()
            prev_hash = row["hash"] if row is not None and row["hash"] else _CHAIN_GENESIS
            ts = datetime.now(timezone.utc).isoformat()
            new_hash = _event_hash(prev_hash, ts, kind, payload_json)
            cur = conn.execute(
                "INSERT INTO events (ts, kind, payload_json, prev_hash, hash) VALUES (?, ?, ?, ?, ?)",
                (ts, kind, payload_json, prev_hash, new_hash),
            )
            conn.commit()
            return int(cur.lastrowid or 0)
    finally:
        _release(conn)


def verify_chain() -> Dict[str, Any]:
    """Recompute the audit hash chain and report the first tampered row.

    Returns ``{"valid": bool, "first_bad_id": int | None, "checked": int}``.
    ``valid`` is True for an empty ledger.
    """
    conn = _connect()
    try:
        rows = conn.execute("SELECT id, ts, kind, payload_json, prev_hash, hash FROM events ORDER BY id ASC").fetchall()
    finally:
        _release(conn)
    last_hash = _CHAIN_GENESIS
    checked = 0
    for row in rows:
        expected_prev = last_hash
        expected_hash = _event_hash(expected_prev, row["ts"], row["kind"], row["payload_json"])
        if row["prev_hash"] != expected_prev or not hmac.compare_digest(str(row["hash"]), expected_hash):
            return {"valid": False, "first_bad_id": row["id"], "checked": checked}
        last_hash = expected_hash
        checked += 1
    return {"valid": True, "first_bad_id": None, "checked": checked}


def list_events(
    limit: int = 100,
    kind: Optional[str] = None,
    before_id: Optional[int] = None,
) -> List[Dict[str, Any]]:
    conn = _connect()
    try:
        lim = max(0, int(limit))
        before = None if before_id is None else int(before_id)
        # Fully static SQL: optional filters use IS NULL guards, so no
        # caller-supplied value is ever interpolated into the query text.
        sql = (
            "SELECT id, ts, kind, payload_json FROM events "
            "WHERE (? IS NULL OR kind = ?) AND (? IS NULL OR id < ?) "
            "ORDER BY id DESC LIMIT ?"
        )
        rows = conn.execute(sql, (kind, kind, before, before, lim)).fetchall()
        events: List[Dict[str, Any]] = []
        for row in rows:
            events.append(
                {
                    "id": row["id"],
                    "ts": row["ts"],
                    "kind": row["kind"],
                    "payload": json.loads(row["payload_json"]),
                }
            )
        return events
    finally:
        _release(conn)


def list_events_paginated(
    limit: int = 100,
    before_id: Optional[int] = None,
    kind: Optional[str] = None,
) -> Dict[str, Any]:
    lim = max(1, int(limit))
    rows = list_events(limit=lim + 1, kind=kind, before_id=before_id)
    has_more = len(rows) > lim
    items = rows[:lim]
    next_before_id = items[-1]["id"] if has_more and items else None
    return {"items": items, "next_before_id": next_before_id}


def aggregate_event_counts() -> Dict[str, Any]:
    conn = _connect()
    try:
        events_by_kind: Dict[str, int] = {
            row["kind"]: int(row["n"]) for row in conn.execute("SELECT kind, COUNT(*) AS n FROM events GROUP BY kind")
        }
        actions_by_outcome: Dict[str, int] = {
            row["outcome"]: int(row["n"])
            for row in conn.execute(
                """
                SELECT json_extract(payload_json, '$.outcome') AS outcome, COUNT(*) AS n
                FROM events
                WHERE kind = 'action_check'
                GROUP BY outcome
                """
            )
            if row["outcome"] is not None
        }
        return {
            "events_by_kind": events_by_kind,
            "actions_by_outcome": actions_by_outcome,
        }
    finally:
        _release(conn)


def clear_events() -> None:
    init_db()
    conn = _connect()
    try:
        conn.execute("DELETE FROM events")
        conn.commit()
    finally:
        _release(conn)


def _row_to_approval(row: sqlite3.Row) -> Dict[str, Any]:
    rec: Dict[str, Any] = {
        "action": json.loads(row["action_json"]),
        "decision": json.loads(row["decision_json"]),
        "user_task": row["user_task"],
        "status": row["status"],
        "note": row["note"],
    }
    if row["token"] is not None:
        rec["approval_token"] = row["token"]
    return rec


def save_approval(action_id: str, rec: Dict[str, Any]) -> None:
    conn = _connect()
    try:
        ts = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            INSERT INTO approvals (id, action_json, decision_json, user_task, status, note, token, ts)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                action_json = excluded.action_json,
                decision_json = excluded.decision_json,
                user_task = excluded.user_task,
                status = excluded.status,
                note = excluded.note,
                token = excluded.token,
                ts = excluded.ts
            """,
            (
                action_id,
                json.dumps(rec["action"], ensure_ascii=False),
                json.dumps(rec["decision"], ensure_ascii=False),
                str(rec.get("user_task", "")),
                str(rec.get("status", "pending")),
                str(rec.get("note", "")),
                rec.get("approval_token"),
                ts,
            ),
        )
        conn.commit()
    finally:
        _release(conn)


def get_approval(action_id: str) -> Optional[Dict[str, Any]]:
    conn = _connect()
    try:
        row = conn.execute(
            "SELECT id, action_json, decision_json, user_task, status, note, token, ts FROM approvals WHERE id = ?",
            (action_id,),
        ).fetchone()
        return _row_to_approval(row) if row is not None else None
    finally:
        _release(conn)


def list_approvals() -> List[Dict[str, Any]]:
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT id, action_json, decision_json, user_task, status, note, token, ts FROM approvals ORDER BY ts ASC"
        ).fetchall()
        return [_row_to_approval(r) for r in rows]
    finally:
        _release(conn)


def update_approval(
    action_id: str,
    status: str,
    note: str = "",
    token: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    conn = _connect()
    try:
        cur = conn.execute(
            "UPDATE approvals SET status = ?, note = ?, token = ? WHERE id = ?",
            (status, note, token, action_id),
        )
        conn.commit()
        if cur.rowcount == 0:
            return None
        row = conn.execute(
            "SELECT id, action_json, decision_json, user_task, status, note, token, ts FROM approvals WHERE id = ?",
            (action_id,),
        ).fetchone()
        return _row_to_approval(row) if row is not None else None
    finally:
        _release(conn)


def delete_approval(action_id: str) -> bool:
    conn = _connect()
    try:
        cur = conn.execute("DELETE FROM approvals WHERE id = ?", (action_id,))
        conn.commit()
        return cur.rowcount > 0
    finally:
        _release(conn)


def clear_approvals() -> None:
    init_db()
    conn = _connect()
    try:
        conn.execute("DELETE FROM approvals")
        conn.commit()
    finally:
        _release(conn)


def record_action_id(action_id: str) -> None:
    conn = _connect()
    try:
        ts = datetime.now(timezone.utc).isoformat()
        conn.execute(
            "INSERT INTO action_ids (id, ts) VALUES (?, ?)",
            (action_id, ts),
        )
        conn.commit()
    finally:
        _release(conn)


def clear_action_ids() -> None:
    init_db()
    conn = _connect()
    try:
        conn.execute("DELETE FROM action_ids")
        conn.commit()
    finally:
        _release(conn)


# --- persisted taint / canary state ------------------------------------------


def upsert_origin(
    item_id: str,
    source: str,
    trust: str,
    scan_verdict: Optional[str],
    reason: str,
    snapshot: Optional[Dict[str, Any]] = None,
) -> None:
    """Write-through an origin record. A missing snapshot keeps the stored one."""
    init_db()
    conn = _connect()
    try:
        ts = datetime.now(timezone.utc).isoformat()
        snapshot_json = None if snapshot is None else json.dumps(snapshot, ensure_ascii=False)
        conn.execute(
            """
            INSERT INTO origins (item_id, source, trust, scan_verdict, reason, snapshot_json, ts)
            VALUES (?, ?, ?, ?, ?, COALESCE(?, '{}'), ?)
            ON CONFLICT(item_id) DO UPDATE SET
                source = excluded.source,
                trust = excluded.trust,
                scan_verdict = excluded.scan_verdict,
                reason = excluded.reason,
                snapshot_json = COALESCE(?, origins.snapshot_json),
                ts = excluded.ts
            """,
            (item_id, source, trust, scan_verdict, reason, snapshot_json, ts, snapshot_json),
        )
        conn.commit()
    finally:
        _release(conn)


def set_origin_snapshot(item_id: str, snapshot: Dict[str, Any]) -> None:
    init_db()
    conn = _connect()
    try:
        conn.execute(
            "UPDATE origins SET snapshot_json = ? WHERE item_id = ?",
            (json.dumps(snapshot, ensure_ascii=False), item_id),
        )
        conn.commit()
    finally:
        _release(conn)


def list_origins() -> List[Dict[str, Any]]:
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT item_id, source, trust, scan_verdict, reason, snapshot_json FROM origins ORDER BY ts ASC"
        ).fetchall()
    finally:
        _release(conn)
    out: List[Dict[str, Any]] = []
    for row in rows:
        try:
            snapshot = json.loads(row["snapshot_json"] or "{}")
        except (TypeError, ValueError):
            snapshot = {}
        out.append(
            {
                "item_id": row["item_id"],
                "source": row["source"],
                "trust": row["trust"],
                "scan_verdict": row["scan_verdict"],
                "reason": row["reason"],
                "snapshot": snapshot if isinstance(snapshot, dict) else {},
            }
        )
    return out


def clear_origins() -> None:
    init_db()
    conn = _connect()
    try:
        conn.execute("DELETE FROM origins")
        conn.commit()
    finally:
        _release(conn)


def save_canary(token: str, prefix: str = "") -> None:
    init_db()
    conn = _connect()
    try:
        ts = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            INSERT INTO canaries (token, prefix, ts) VALUES (?, ?, ?)
            ON CONFLICT(token) DO UPDATE SET prefix = excluded.prefix
            """,
            (token, prefix, ts),
        )
        conn.commit()
    finally:
        _release(conn)


def list_canaries() -> List[str]:
    conn = _connect()
    try:
        rows = conn.execute("SELECT token FROM canaries ORDER BY ts ASC").fetchall()
        return [row["token"] for row in rows]
    finally:
        _release(conn)


def clear_canaries() -> None:
    init_db()
    conn = _connect()
    try:
        conn.execute("DELETE FROM canaries")
        conn.commit()
    finally:
        _release(conn)


# --- scoped agent keys -------------------------------------------------------


def _row_to_agent(row: sqlite3.Row, include_hash: bool = False) -> Dict[str, Any]:
    rec: Dict[str, Any] = {
        "id": row["id"],
        "name": row["name"],
        "scopes": [s for s in str(row["scopes"]).split(",") if s],
        "created_ts": row["created_ts"],
        "disabled": bool(row["disabled"]),
    }
    if include_hash:
        rec["key_hash"] = row["key_hash"]
    return rec


def create_agent(
    agent_id: str,
    name: str,
    scopes: List[str],
    key_lookup: str,
    key_hash: str,
) -> Dict[str, Any]:
    init_db()
    conn = _connect()
    try:
        ts = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            INSERT INTO agents (id, name, scopes, key_lookup, key_hash, created_ts, disabled)
            VALUES (?, ?, ?, ?, ?, ?, 0)
            """,
            (agent_id, name, ",".join(scopes), key_lookup, key_hash, ts),
        )
        conn.commit()
    except sqlite3.IntegrityError as exc:
        raise ValueError(f"Agent '{agent_id}' already exists") from exc
    finally:
        _release(conn)
    return {"id": agent_id, "name": name, "scopes": list(scopes), "disabled": False}


def list_agents() -> List[Dict[str, Any]]:
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT id, name, scopes, created_ts, disabled FROM agents ORDER BY created_ts ASC"
        ).fetchall()
    finally:
        _release(conn)
    return [_row_to_agent(row) for row in rows]


def find_agent_by_lookup(key_lookup: str) -> Optional[Dict[str, Any]]:
    conn = _connect()
    try:
        row = conn.execute(
            "SELECT id, name, scopes, key_hash, created_ts, disabled FROM agents WHERE key_lookup = ?",
            (key_lookup,),
        ).fetchone()
    finally:
        _release(conn)
    return _row_to_agent(row, include_hash=True) if row is not None else None


def delete_agent(agent_id: str) -> bool:
    conn = _connect()
    try:
        cur = conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))
        conn.commit()
        return cur.rowcount > 0
    finally:
        _release(conn)


def clear_agents() -> None:
    init_db()
    conn = _connect()
    try:
        conn.execute("DELETE FROM agents")
        conn.commit()
    finally:
        _release(conn)
