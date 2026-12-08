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

    from app.audit import init_db
    from app.main import firewall

    init_db()
    firewall.reset()
    yield
    firewall.reset()


@pytest.fixture
def client():
    from app.main import app

    with TestClient(app, headers={"X-API-Key": "test-key"}) as test_client:
        yield test_client
