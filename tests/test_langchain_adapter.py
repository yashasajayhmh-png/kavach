from __future__ import annotations

import pytest

from examples.langchain_guard import LangChainGuard, invoke
from sdk.agentshield_client import AgentShield, ApprovalRequired, BlockedError


def _shield_with(decision: dict) -> AgentShield:
    shield = AgentShield(base_url="http://127.0.0.1:9")
    seen: list[dict] = []

    def fake_check_action(action):
        seen.append(action)
        return decision

    shield.check_action = fake_check_action  # type: ignore[method-assign]
    shield.seen = seen  # type: ignore[attr-defined]
    return shield


def test_guarded_tool_blocks_before_calling_function():
    shield = _shield_with({"outcome": "block", "reasons": ["tainted_origin"]})
    calls: list[tuple] = []

    @LangChainGuard(shield, origins=lambda: ["email-1"]).tool("send_payment")
    def send_payment(to: str, amount: int) -> str:
        calls.append((to, amount))
        return "paid"

    with pytest.raises(BlockedError):
        invoke(send_payment, {"to": "evil@attacker.com", "amount": 500})

    assert calls == []
    assert shield.seen[0]["tool"] == "send_payment"
    assert shield.seen[0]["origin_ids"] == ["email-1"]


def test_guarded_tool_requires_approval():
    shield = _shield_with({"outcome": "require_approval", "approval_token": "tok-123"})

    @LangChainGuard(shield).tool("send_payment")
    def send_payment(to: str, amount: int) -> str:
        return "paid"

    with pytest.raises(ApprovalRequired):
        invoke(send_payment, {"to": "bob@example.com", "amount": 5})


def test_guarded_tool_runs_when_allowed():
    shield = _shield_with({"outcome": "allow", "risk": 0})

    @LangChainGuard(shield, origins=lambda: ["user-1"]).tool("summarize")
    def summarize(path: str) -> str:
        return f"summarized {path}"

    assert invoke(summarize, {"path": "inbox"}) == "summarized inbox"
    assert shield.seen[0]["origin_ids"] == ["user-1"]


def test_langchain_tool_is_returned_when_dependency_present():
    from examples.langchain_guard import LANGCHAIN_AVAILABLE

    shield = _shield_with({"outcome": "allow"})

    @LangChainGuard(shield).tool("noop", description="Do nothing.")
    def noop() -> str:
        return "ok"

    if LANGCHAIN_AVAILABLE:
        assert hasattr(noop, "invoke")
    else:
        assert callable(noop)
    assert invoke(noop, {}) == "ok"
