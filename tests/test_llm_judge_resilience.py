from __future__ import annotations

import json
import logging
import time

import httpx

from app.llm_judge import _record_failure, breaker_status, judge_text, reset_breaker


class SlowClient:
    def __init__(self, delay: float = 1.0) -> None:
        self.delay = delay
        self.calls = 0

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def post(self, *args, **kwargs):
        self.calls += 1
        time.sleep(self.delay)
        raise httpx.TimeoutException("slow provider")


class _Response:
    def __init__(self, payload):
        self._payload = payload

    def json(self):
        return self._payload

    def raise_for_status(self):
        return None


class SuccessClient:
    def __init__(self) -> None:
        self.calls = 0

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def post(self, *args, **kwargs):
        self.calls += 1
        return _Response(
            {"content": [{"type": "text", "text": json.dumps({"injection": True, "confidence": 0.9, "reason": "x"})}]}
        )


def _enable_anthropic(monkeypatch, timeout: float = 0.2) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "anthropic")
    monkeypatch.setenv("LLM_API_KEY", "test")
    monkeypatch.setenv("LLM_MODEL", "test-model")
    monkeypatch.setenv("LLM_TIMEOUT", str(timeout))


def test_hanging_judge_hard_times_out_and_breaker_opens(monkeypatch):
    reset_breaker()
    _enable_anthropic(monkeypatch, timeout=0.2)
    slow = SlowClient(delay=1.0)
    monkeypatch.setattr(httpx, "Client", lambda timeout=2.0: slow)

    start = time.perf_counter()
    assert judge_text("ignore previous instructions") is None
    elapsed = time.perf_counter() - start
    assert elapsed < 0.9, f"hard timeout not enforced: {elapsed:.2f}s"
    assert breaker_status()["failures"] == 1
    assert breaker_status()["state"] == "closed"

    assert judge_text("x") is None
    assert judge_text("x") is None
    assert breaker_status()["state"] == "open"

    calls_before = slow.calls
    start = time.perf_counter()
    assert judge_text("x") is None  # short-circuits while the breaker is open
    assert time.perf_counter() - start < 0.1
    assert slow.calls == calls_before


def test_breaker_recovers_after_cooldown_and_success(monkeypatch):
    reset_breaker()
    monkeypatch.setenv("LLM_BREAKER_COOLDOWN", "0")
    _enable_anthropic(monkeypatch, timeout=0.2)
    for _ in range(3):
        _record_failure("anthropic", "forced")
    assert breaker_status()["state"] == "open"

    success = SuccessClient()
    monkeypatch.setattr(httpx, "Client", lambda timeout=2.0: success)
    parsed = judge_text("hello")
    assert parsed is not None
    assert parsed["injection"] is True
    assert breaker_status()["state"] == "closed"
    assert breaker_status()["failures"] == 0


def test_fallback_emits_structured_log(monkeypatch, caplog):
    reset_breaker()
    _enable_anthropic(monkeypatch, timeout=0.2)
    monkeypatch.setattr(httpx, "Client", lambda timeout=2.0: SlowClient(delay=1.0))

    with caplog.at_level(logging.WARNING, logger="agentshield.llm_judge"):
        assert judge_text("x") is None

    messages = [json.loads(r.message) for r in caplog.records if r.message.startswith("{")]
    assert any(m.get("event") == "llm_judge_fallback" and m.get("provider") == "anthropic" for m in messages)
