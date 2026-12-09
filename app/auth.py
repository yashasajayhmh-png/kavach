from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
from typing import Any, Dict, FrozenSet, Optional

from . import audit

ALL_SCOPES: FrozenSet[str] = frozenset({"ingest", "action", "admin"})
_PBKDF2_ITERATIONS = 100_000

# Successful verifications are cached by lookup digest so the deliberately
# slow PBKDF2 derivation runs once per key per process, not on every request.
_verified: Dict[str, Dict[str, Any]] = {}
_lock = threading.Lock()


def generate_api_key() -> str:
    """Return a new high-entropy bearer key (shown to the caller exactly once)."""
    return "ask_" + secrets.token_urlsafe(32)


def key_lookup(key: str) -> str:
    """Fast lookup digest used to find a candidate row before slow verification."""
    return hashlib.sha256(f"agentshield:{key}".encode("utf-8")).hexdigest()


def hash_key(key: str) -> str:
    """PBKDF2-SHA256 hash with a per-key random salt, stored as a single string."""
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", key.encode("utf-8"), salt.encode("ascii"), _PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${salt}${digest.hex()}"


def verify_key(key: str, stored: str) -> bool:
    try:
        algo, iterations, salt, digest_hex = stored.split("$", 3)
        expected = bytes.fromhex(digest_hex)
    except (ValueError, AttributeError):
        return False
    if algo != "pbkdf2_sha256":
        return False
    try:
        actual = hashlib.pbkdf2_hmac("sha256", key.encode("utf-8"), salt.encode("ascii"), int(iterations))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def authenticate_agent(key: str) -> Optional[Dict[str, Any]]:
    """Resolve an API key to {agent_id, scopes} or None. Fail closed on mismatch."""
    if not key:
        return None
    lookup = key_lookup(key)
    with _lock:
        cached = _verified.get(lookup)
    if cached is not None:
        return cached
    row = audit.find_agent_by_lookup(lookup)
    if row is None or row.get("disabled"):
        return None
    if not verify_key(key, str(row.get("key_hash", ""))):
        return None
    principal = {
        "agent_id": row["id"],
        "scopes": frozenset(row.get("scopes") or []),
    }
    with _lock:
        _verified[lookup] = principal
    return principal


def clear_agent_cache() -> None:
    with _lock:
        _verified.clear()
