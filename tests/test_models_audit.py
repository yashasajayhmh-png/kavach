from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app import audit
from app.models import ActionRequest, ContentItem, Decision, ScanResult, Source, TrustLevel


def test_models_reject_bad_source():
    with pytest.raises(ValidationError):
        ContentItem(id="1", source="nope", trust=TrustLevel.untrusted, text="x")  # type: ignore[arg-type]


def test_models_reject_bad_verdict():
    with pytest.raises(ValidationError):
        ScanResult(score=10, verdict="maybe", findings=[], layers_used=["rules"])  # type: ignore[arg-type]


def test_models_accept_valid():
    item = ContentItem(id="c1", source=Source.email, trust=TrustLevel.untrusted, text="hello")
    assert item.source == Source.email
    sr = ScanResult(score=0, verdict="clean", findings=[], layers_used=["rules"])
    assert sr.verdict == "clean"
    ar = ActionRequest(id="a1", tool="send_payment", params={"amount": 10}, origin_ids=["c1"])
    assert ar.tool == "send_payment"
    d = Decision(outcome="block", risk=90, reasons=["bad"])
    assert d.outcome == "block"


def test_audit_log_list_clear(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db = tmp_path / "test.db"
    monkeypatch.setenv("AGENTSHIELD_DB", str(db))
    audit.clear_events()
    audit.log_event("ingest", {"msg": "first"})
    audit.log_event("action", {"msg": "second"})
    events = audit.list_events(limit=10)
    assert len(events) == 2
    assert events[0]["kind"] == "action"  # newest first
    assert events[1]["kind"] == "ingest"
    assert events[0]["payload"]["msg"] == "second"
    audit.clear_events()
    assert audit.list_events() == []


def test_health_endpoint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db = tmp_path / "test.db"
    monkeypatch.setenv("AGENTSHIELD_DB", str(db))
    # import after env set
    from app.main import app
    client = TestClient(app)
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}
