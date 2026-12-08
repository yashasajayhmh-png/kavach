from __future__ import annotations

import functools
import inspect
import uuid
from typing import Any, Callable, Dict, Iterable, Mapping, Optional

import httpx


class AgentShieldError(RuntimeError):
    """Raised when the AgentShield API returns an error."""


class BlockedError(AgentShieldError):
    def __init__(self, tool: str, decision: Dict[str, Any]) -> None:
        self.tool = tool
        self.decision = decision
        reasons = "; ".join(decision.get("reasons") or [])
        super().__init__(f"Action '{tool}' blocked" + (f": {reasons}" if reasons else ""))


class ApprovalRequired(AgentShieldError):
    def __init__(self, tool: str, token: Optional[str], decision: Dict[str, Any]) -> None:
        self.tool = tool
        self.token = token
        self.decision = decision
        super().__init__(f"Approval required for '{tool}' (token={token})")


class AgentShield:
    """Tiny synchronous client for the AgentShield HTTP API."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000",
        api_key: str = "",
        timeout: float = 10.0,
        client: Optional[Any] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.headers = {"X-API-Key": api_key} if api_key else {}
        self._owns_client = client is None
        self._client = client if client is not None else httpx.Client(timeout=timeout)

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> "AgentShield":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _post(self, path: str, payload: Mapping[str, Any]) -> Dict[str, Any]:
        url = f"{self.base_url}{path}" if self.base_url else path
        resp = self._client.post(url, json=dict(payload), headers=self.headers)
        if resp.status_code >= 400:
            try:
                detail = resp.json()
            except Exception:
                detail = resp.text
            raise AgentShieldError(f"AgentShield request failed ({resp.status_code}): {detail}")
        return resp.json()

    def ingest(self, item: Mapping[str, Any]) -> Dict[str, Any]:
        return self._post("/api/v1/ingest", item)

    def check_action(self, action: Mapping[str, Any]) -> Dict[str, Any]:
        return self._post("/api/v1/action", action)

    def sanitize(self, text: str) -> Dict[str, Any]:
        return self._post("/api/v1/sanitize", {"text": text})

    def guard(
        self,
        tool: str,
        origins: Optional[Any] = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Check the action with AgentShield before running the wrapped function."""

        def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            signature = inspect.signature(func)

            @functools.wraps(func)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                bound = signature.bind_partial(*args, **kwargs)
                params = {k: v for k, v in bound.arguments.items() if k not in ("self", "cls")}
                origin_ids: Iterable[str]
                if callable(origins):
                    try:
                        origin_ids = origins(*args, **kwargs)
                    except TypeError:
                        origin_ids = origins()
                else:
                    origin_ids = origins or []
                decision = self.check_action(
                    {
                        "id": f"{tool}_{uuid.uuid4().hex}",
                        "tool": tool,
                        "params": params,
                        "origin_ids": list(origin_ids),
                    }
                )
                outcome = decision.get("outcome")
                if outcome == "block":
                    raise BlockedError(tool, decision)
                if outcome == "require_approval":
                    raise ApprovalRequired(tool, decision.get("approval_token"), decision)
                return func(*args, **kwargs)

            return wrapper

        return decorator
