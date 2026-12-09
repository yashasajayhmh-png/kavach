from __future__ import annotations

import os

import pytest
from fastapi.testclient import TestClient

# Keep the fail-closed auth path enabled during tests without requiring callers
# to export AGENTSHIELD_API_KEY in their shell.
os.environ.setdefault("AGENTSHIELD_API_KEY", "test-key")


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTSHIELD_API_KEY", "test-key")
    monkeypatch.setenv("AGENTSHIELD_DB", str(tmp_path / "agentshield-test.db"))

    from app import main as app_main
    from app.audit import init_db
    from app.auth import clear_agent_cache
    from app.llm_judge import reset_breaker
    from app.main import firewall

    # Process-global state (rate limiter, key cache, judge breaker) starts clean
    # for every test so one test cannot leak into another.
    app_main._rate_buckets.clear()
    app_main._last_rate_limit = None
    clear_agent_cache()
    reset_breaker()

    init_db()
    firewall.reset()
    yield
    firewall.reset()


@pytest.fixture
def client():
    from app.main import app

    with TestClient(app, headers={"X-API-Key": "test-key"}) as test_client:
        yield test_client
