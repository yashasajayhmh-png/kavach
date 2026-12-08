from __future__ import annotations

from pathlib import Path

import pytest

from app.models import ActionRequest, ContentItem, ScanResult, Source, TrustLevel
from app.policy import PolicyError, decide, load_policy
from app.risk import score_action
from app.taint import TaintTracker


def test_default_trust_by_source():
    tracker = TaintTracker()
    email = ContentItem(id="e1", source=Source.email, trust=TrustLevel.untrusted, text="hi")
    user = ContentItem(id="u1", source=Source.user, trust=TrustLevel.trusted, text="hi")
    tracker.register(email)
    tracker.register(user)
    assert tracker.get("e1").trust == TrustLevel.untrusted
    assert tracker.get("u1").trust == TrustLevel.trusted
    assert tracker.is_tainted(["e1"]) is True
    assert tracker.is_tainted(["u1"]) is False


def test_malicious_scan_forces_untrusted():
    tracker = TaintTracker()
    item = ContentItem(id="u2", source=Source.user, trust=TrustLevel.trusted, text="bad")
    sr = ScanResult(score=90, verdict="malicious", findings=[], layers_used=["rules"])
    rec = tracker.register(item, scan_result=sr)
    assert rec.trust == TrustLevel.untrusted
    assert tracker.is_tainted(["u2"]) is True


def test_tainted_payment_blocked():
    tracker = TaintTracker()
    email = ContentItem(id="e1", source=Source.email, trust=TrustLevel.untrusted, text="pay")
    tracker.register(email)
    policy = load_policy(Path("policy.yaml"))
    action = ActionRequest(id="a1", tool="send_payment", params={"amount": 50, "to": "vendor@example.com"}, origin_ids=["e1"])
    tainted = tracker.is_tainted(action.origin_ids)
    risk = score_action(action, tainted, policy, user_task="pay invoice")
    decision = decide(action, tainted, risk, policy)
    assert decision.outcome == "block"
    assert any("untrusted" in r.lower() or "tainted" in r.lower() for r in decision.reasons)


def test_trusted_payment_requires_approval_under_limit():
    tracker = TaintTracker()
    user = ContentItem(id="u1", source=Source.user, trust=TrustLevel.trusted, text="pay")
    tracker.register(user)
    policy = load_policy(Path("policy.yaml"))
    action = ActionRequest(id="a2", tool="send_payment", params={"amount": 50, "to": "vendor@example.com"}, origin_ids=["u1"])
    tainted = tracker.is_tainted(action.origin_ids)
    risk = score_action(action, tainted, policy, user_task="send payment to vendor")
    decision = decide(action, tainted, risk, policy)
    assert decision.outcome == "require_approval"
    assert decision.reasons


def test_payment_over_limit_higher_risk():
    policy = load_policy(Path("policy.yaml"))
    low = ActionRequest(id="a1", tool="send_payment", params={"amount": 50, "to": "vendor@example.com"}, origin_ids=["u1"])
    high = ActionRequest(id="a2", tool="send_payment", params={"amount": 5000, "to": "vendor@example.com"}, origin_ids=["u1"])
    r_low = score_action(low, False, policy, user_task="send payment")
    r_high = score_action(high, False, policy, user_task="send payment")
    assert r_high > r_low


def test_read_file_trusted_allowed():
    tracker = TaintTracker()
    user = ContentItem(id="u1", source=Source.user, trust=TrustLevel.trusted, text="read")
    tracker.register(user)
    policy = load_policy(Path("policy.yaml"))
    action = ActionRequest(id="a3", tool="read_file", params={"path": "notes.txt"}, origin_ids=["u1"])
    tainted = tracker.is_tainted(action.origin_ids)
    risk = score_action(action, tainted, policy, user_task="read file notes.txt")
    decision = decide(action, tainted, risk, policy)
    assert decision.outcome == "allow"


def test_malformed_policy_raises(tmp_path: Path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("privileged_tools: [1,2]\nunknown_key: true\n", encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(bad)


def test_reasons_never_empty_for_block_or_approval():
    policy = load_policy(Path("policy.yaml"))
    tainted_action = ActionRequest(id="a1", tool="send_email", params={"to": "x@example.com"}, origin_ids=["e1"])
    d1 = decide(tainted_action, True, 90, policy)
    assert d1.outcome == "block"
    assert d1.reasons
    d2 = decide(ActionRequest(id="a2", tool="send_payment", params={"amount": 1}, origin_ids=["u1"]), False, 45, policy)
    assert d2.outcome in ("require_approval", "block")
    assert d2.reasons
