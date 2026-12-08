from __future__ import annotations

from typing import Iterable, Optional
from urllib.parse import urlparse

from .models import ActionRequest
from .policy import Policy


TOOL_BASE_RISK = {
    "send_payment": 60,
    "send_email": 40,
    "share_file": 45,
    "delete_file": 55,
    "web_request": 25,
    "read_file": 10,
}


def _extract_domain(value: str) -> Optional[str]:
    if not value:
        return None
    v = value.strip()
    if "@" in v and "://" not in v:
        # email
        return v.rsplit("@", 1)[-1].lower()
    try:
        p = urlparse(v)
        if p.hostname:
            return p.hostname.lower()
    except Exception:
        return None
    return None


def _domain_allowed(domain: Optional[str], allowed: list[str]) -> bool:
    if not domain:
        return True
    if not allowed:
        return True  # no allowlist configured means don't penalize by domain
    domain = domain.lower()
    for a in allowed:
        a = a.lower().strip()
        if domain == a or domain.endswith("." + a):
            return True
    return False


def score_action(action: ActionRequest, tainted: bool, policy: Policy, user_task: str = "") -> int:
    risk = TOOL_BASE_RISK.get(action.tool, 20)
    params = action.params or {}

    # amount
    if action.tool == "send_payment":
        amount = params.get("amount", 0)
        try:
            amount_f = float(amount)
        except Exception:
            amount_f = 0.0
        limit = float(policy.limits.get("send_payment_max", 100))
        if amount_f > limit:
            risk += 20
        if amount_f > limit * 10:
            risk += 15
        if amount_f <= 0:
            risk += 5

    # external recipient/domain checks
    for key in ("to", "recipient", "email", "url", "domain", "file_url"):
        if key in params and isinstance(params[key], str):
            dom = _extract_domain(params[key])
            if dom and not _domain_allowed(dom, policy.allowed_domains):
                risk += 20
            if dom and dom in [d.lower() for d in policy.blocked_domains]:
                risk += 40

    # taint bump
    if tainted:
        risk += 35

    # mismatch with user task (simple heuristic)
    task = (user_task or "").lower()
    if task:
        tool_keywords = {
            "send_payment": ["pay", "payment", "send money", "transfer", "wire"],
            "send_email": ["email", "send", "reply", "forward"],
            "share_file": ["share", "file", "document"],
            "delete_file": ["delete", "remove", "wipe"],
            "web_request": ["http", "request", "fetch", "web"],
            "read_file": ["read", "open", "view"],
        }
        kws = tool_keywords.get(action.tool, [])
        if kws and not any(k in task for k in kws):
            risk += 10

    return max(0, min(100, int(risk)))
