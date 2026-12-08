from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit import clear_events, list_events, log_event
from .dlp import CanaryRegistry, LeakResult, scan_action_params, scan_outbound
from .models import ActionRequest, ContentItem, Decision
from .policy import Policy, decide, load_policy
from .risk import score_action
from .scanner import scan
from .taint import TaintTracker


class DuplicateActionError(ValueError):
    pass


class ApprovalConflictError(ValueError):
    pass


class InvalidApprovalTokenError(PermissionError):
    pass


class Firewall:
    """Core AgentShield pipeline combining scanning, taint tracking, DLP, risk, and policy."""

    def __init__(self, policy_path: str | Path | None = None) -> None:
        self.policy_path = Path(policy_path or os.environ.get("AGENTSHIELD_POLICY", "policy.yaml"))
        self.policy: Policy = load_policy(self.policy_path)
        self.taint = TaintTracker()
        self.canaries = CanaryRegistry()
        self.pending_approvals: Dict[str, Dict[str, Any]] = {}
        self._seen_action_ids: set[str] = set()

    def reload_policy(self, path: str | Path | None = None) -> Policy:
        if path is not None:
            self.policy_path = Path(path)
        self.policy = load_policy(self.policy_path)
        return self.policy

    def ingest(self, item: ContentItem) -> Dict[str, Any]:
        scan_res = scan(item.text, source=item.source.value)
        rec = self.taint.register(item, scan_res)
        tainted = rec.trust.value == "untrusted"
        log_event(
            "ingest",
            {
                "item_id": item.id,
                "source": item.source.value,
                "trust": rec.trust.value,
                "tainted": tainted,
                "score": scan_res.score,
                "verdict": scan_res.verdict,
                "findings": [f.model_dump() for f in scan_res.findings],
            },
        )
        return {
            "item_id": item.id,
            "trust": rec.trust.value,
            "tainted": tainted,
            "reason": rec.reason,
            "scan": scan_res.model_dump(),
        }

    def issue_canary(self, prefix: str = "CANARY") -> str:
        token = self.canaries.issue(prefix=prefix)
        log_event("canary_issued", {"prefix": prefix})
        return token

    def scan_output(self, text: str) -> LeakResult:
        res = scan_outbound(text, canaries=self.canaries.tokens())
        if res.leaked:
            log_event(
                "outbound_leak",
                {
                    "score": res.score,
                    "canaries_hit": len(res.canaries_hit),
                    "findings": [f.model_dump() for f in res.findings],
                },
            )
        return res

    def check_action(self, action: ActionRequest, user_task: str = "") -> Decision:
        if action.id in self._seen_action_ids:
            raise DuplicateActionError(f"Action id '{action.id}' has already been used")
        self._seen_action_ids.add(action.id)

        tainted = self.taint.is_tainted(action.origin_ids) if action.origin_ids else False
        risk = score_action(action, tainted=tainted, policy=self.policy, user_task=user_task)

        leak = scan_action_params(action.params, canaries=self.canaries.tokens())
        if leak.leaked:
            leak_risk = 100 if leak.canaries_hit else max(risk, leak.score)
            reasons = [
                f"Blocked: outbound leak detected ({', '.join(f.rule for f in leak.findings)})."
            ]
            decision = Decision(outcome="block", risk=max(risk, leak_risk), reasons=reasons)
        else:
            decision = decide(action, tainted=tainted, risk=risk, policy=self.policy)

        if decision.outcome == "require_approval":
            self.pending_approvals[action.id] = {
                "action": action.model_dump(),
                "decision": decision.model_dump(),
                "user_task": user_task,
                "status": "pending",
                "note": "",
                "approval_token": secrets.token_urlsafe(24),
            }

        log_event(
            "action_check",
            {
                "action_id": action.id,
                "tool": action.tool,
                "origin_ids": action.origin_ids,
                "tainted": tainted,
                "outcome": decision.outcome,
                "risk": decision.risk,
                "reasons": decision.reasons,
            },
        )
        return decision

    def approve_action(
        self,
        action_id: str,
        approved: bool = True,
        note: str = "",
        token: Optional[str] = None,
        require_token: bool = False,
    ) -> Optional[Dict[str, Any]]:
        rec = self.pending_approvals.get(action_id)
        if rec is None:
            return None
        if rec.get("status") != "pending":
            raise ApprovalConflictError(f"Action '{action_id}' is not pending (status={rec.get('status')})")
        expected = rec.get("approval_token")
        if require_token or token is not None:
            if not token or not expected or not secrets.compare_digest(token, expected):
                raise InvalidApprovalTokenError("Invalid or missing approval token")
        rec.pop("approval_token", None)
        rec["status"] = "approved" if approved else "rejected"
        rec["note"] = note
        log_event(
            "action_approval",
            {"action_id": action_id, "status": rec["status"], "note": note},
        )
        return rec

    def list_approvals(self) -> List[Dict[str, Any]]:
        return list(self.pending_approvals.values())

    def events(self, limit: int = 100) -> List[Dict[str, Any]]:
        return list_events(limit=limit)

    def reset(self) -> None:
        self.taint.clear()
        self.canaries.clear()
        self.pending_approvals.clear()
        self._seen_action_ids.clear()
        clear_events()
