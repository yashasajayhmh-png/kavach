from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


def _db_path() -> Path:
    return Path(os.environ.get("AGENTSHIELD_DB", "agentshield.db"))


def _connect() -> sqlite3.Connection:
    path = _db_path()
    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    return conn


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
        conn.commit()
    finally:
        conn.close()


def log_event(kind: str, payload: Dict[str, Any]) -> int:
    init_db()
    conn = _connect()
    try:
        ts = datetime.now(timezone.utc).isoformat()
        cur = conn.execute(
            "INSERT INTO events (ts, kind, payload_json) VALUES (?, ?, ?)",
            (ts, kind, json.dumps(payload, ensure_ascii=False)),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def list_events(limit: int = 100) -> List[Dict[str, Any]]:
    init_db()
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT id, ts, kind, payload_json FROM events ORDER BY id DESC LIMIT ?",
            (max(0, int(limit)),),
        ).fetchall()
        events: List[Dict[str, Any]] = []
        for row in rows:
            payload = json.loads(row["payload_json"])
            events.append(
                {
                    "id": row["id"],
                    "ts": row["ts"],
                    "kind": row["kind"],
                    "payload": payload,
                }
            )
        return events
    finally:
        conn.close()


def clear_events() -> None:
    init_db()
    conn = _connect()
    try:
        conn.execute("DELETE FROM events")
        conn.commit()
    finally:
        conn.close()
