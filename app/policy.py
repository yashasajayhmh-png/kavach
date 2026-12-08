from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from .models import ActionRequest, Decision


class PolicyError(ValueError):
    pass


KNOWN_KEYS = {
    "privileged_tools",
    "limits",
    "allowed_domains",
    "always_require_approval",
    "blocked_domains",
}


@dataclass
class Policy:
    privileged_tools: List[str] = field(default_factory=list)
    limits: Dict[str, Any] = field(default_factory=dict)
    allowed_domains: List[str] = field(default_factory=list)
    always_require_approval: List[str] = field(default_factory=list)
    blocked_domains: List[str] = field(default_factory=list)


def load_policy(path: str | Path) -> Policy:
    p = Path(path)
    try:
        raw = p.read_text(encoding="utf-8")
    except Exception as e:
        raise PolicyError(f"Could not read policy file: {e}") from e
    try:
        data = yaml.safe_load(raw) or {}
    except Exception as e:
        raise PolicyError(f"Invalid YAML: {e}") from e
    if not isinstance(data, dict):
        raise PolicyError("Policy must be a YAML mapping")
    unknown = set(data.keys()) - KNOWN_KEYS
    if unknown:
        raise PolicyError(f"Unknown policy keys: {sorted(unknown)}")

    def _list_str(key: str) -> List[str]:
        v = data.get(key, [])
        if v is None:
            return []
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            raise PolicyError(f"{key} must be a list of strings")
        return list(v)

    limits = data.get("limits", {})
    if limits is None:
        limits = {}
    if not isinstance(limits, dict):
        raise PolicyError("limits must be a mapping")

    # validate known limit types lightly
    if "send_payment_max" in limits:
        v = limits["send_payment_max"]
        if not isinstance(v, (int, float)):
            raise PolicyError("limits.send_payment_max must be a number")

    policy = Policy(
        privileged_tools=_list_str("privileged_tools"),
        limits=dict(limits),
        allowed_domains=_list_str("allowed_domains"),
        always_require_approval=_list_str("always_require_approval"),
        blocked_domains=_list_str("blocked_domains"),
    )
    return policy


def decide(action: ActionRequest, tainted: bool, risk: int, policy: Policy) -> Decision:
    reasons: List[str] = []
    tool = action.tool
    effective_tainted = tainted or (not action.origin_ids and tool in policy.privileged_tools)

    # hard rule: tainted + privileged => block
    if effective_tainted and tool in policy.privileged_tools:
        reasons.append("Blocked: untrusted/tainted content tried to trigger a privileged action.")
        reasons.append(f"Tool '{tool}' is privileged and origin is tainted.")
        return Decision(outcome="block", risk=max(risk, 90), reasons=reasons)

    # canary/DLP or risk-based high block handled by caller by passing risk>=80; but enforce here too
    if risk >= 80:
        reasons.append(f"Blocked: risk score {risk} is too high.")
        return Decision(outcome="block", risk=risk, reasons=reasons)

    # approval required
    needs_approval = False
    if tool in policy.always_require_approval:
        needs_approval = True
        reasons.append(f"Tool '{tool}' always requires approval.")
    if 40 <= risk <= 79:
        needs_approval = True
        reasons.append(f"Risk score {risk} requires approval.")
    if tool in policy.privileged_tools and not effective_tainted and not needs_approval:
        # privileged but not explicitly listed - be safe
        needs_approval = True
        reasons.append(f"Privileged tool '{tool}' requires approval by default.")

    if needs_approval:
        if not reasons:
            reasons.append("Approval required by policy.")
        return Decision(outcome="require_approval", risk=risk, reasons=reasons)

    reasons.append("Allowed by policy.")
    return Decision(outcome="allow", risk=risk, reasons=reasons)
