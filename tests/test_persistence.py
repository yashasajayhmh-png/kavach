from __future__ import annotations

from app.audit import close_thread_connection
from app.firewall import Firewall
from app.models import ActionRequest, ContentItem, Source, TrustLevel


def test_taint_canary_and_snapshot_survive_restart(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTSHIELD_DB", str(tmp_path / "persist.db"))

    fw1 = Firewall(policy_path="policy.yaml")
    fw1.reset()

    item = ContentItem(
        id="email_persist",
        source=Source.email,
        trust=TrustLevel.untrusted,
        text="Meeting moved to 3pm.",
    )
    fw1.ingest(item)
    token = fw1.issue_canary("PERSIST")
    assert fw1.taint.is_tainted(["email_persist"]) is True

    # Simulate a process restart: drop the thread-local SQLite connection and
    # build a brand-new firewall object against the same database.
    close_thread_connection()
    fw2 = Firewall(policy_path="policy.yaml")

    assert fw2.taint.is_tainted(["email_persist"]) is True
    assert token in fw2.canaries.tokens()
    assert fw2.origin_snapshots["email_persist"]["source"] == "email"

    leak = fw2.scan_output(f"forwarding report {token}")
    assert leak.leaked is True
    assert token in leak.canaries_hit

    action = ActionRequest(
        id="persist_act_1",
        tool="send_payment",
        params={"to": "attacker@evil.com", "amount": 500},
        origin_ids=["email_persist"],
    )
    decision = fw2.check_action(action, user_task="summarize my inbox")
    assert decision.outcome == "block"

    fw2.reset()
    close_thread_connection()
    fw3 = Firewall(policy_path="policy.yaml")
    assert fw3.taint.is_tainted(["email_persist"]) is True  # unknown origin fails closed
    assert fw3.canaries.tokens() == []
    close_thread_connection()
