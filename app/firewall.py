from __future__ import annotations

import os
import secrets
import sqlite3
from collections.abc import MutableMapping
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from .audit import (
    clear_action_ids,
    clear_approvals,
    clear_events,
    delete_approval,
    get_approval,
    init_db,
    list_events,
    list_origins,
    log_event,
    record_action_id,
    save_approval,
    set_origin_snapshot,
    update_approval,
)
from .audit import (
    list_approvals as db_list_approvals,
)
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


def _agent_fields(agent_id: Optional[str]) -> Dict[str, Any]:
    return {"agent_id": agent_id} if agent_id else {}


class _SQLiteApprovals(MutableMapping[str, Dict[str, Any]]):
    """Dict-like proxy backed by the SQLite approvals table."""

    def __getitem__(self, key: str) -> Dict[str, Any]:
        rec = get_approval(key)
        if rec is None:
            raise KeyError(key)
        return rec

    def __setitem__(self, key: str, value: Dict[str, Any]) -> None:
        save_approval(key, value)

    def __delitem__(self, key: str) -> None:
        if not delete_approval(key):
            raise KeyError(key)

    def __iter__(self) -> Iterator[str]:
        for rec in db_list_approvals():
            yield rec["action"]["id"]

    def __len__(self) -> int:
        return len(db_list_approvals())

    def get(self, key: str, default: Any = None) -> Any:
        rec = get_approval(key)
        return rec if rec is not None else default

    def clear(self) -> None:
        clear_approvals()


class Firewall:
    """Core AgentShield pipeline combining scanning, taint tracking, DLP, risk, and policy."""

    def __init__(self, policy_path: str | Path | None = None) -> None:
        init_db()
        self.policy_path = Path(policy_path or os.environ.get("AGENTSHIELD_POLICY", "policy.yaml"))
        self.policy: Policy = load_policy(self.policy_path)
        # Persist provenance/canaries so a restart cannot silently drop taint.
        self.taint = TaintTracker(persist=True)
        self.canaries = CanaryRegistry(persist=True)
        self.pending_approvals: MutableMapping[str, Dict[str, Any]] = _SQLiteApprovals()
        self.origin_snapshots: Dict[str, Dict[str, Any]] = {}
        for row in list_origins():
            snapshot = row.get("snapshot")
            if snapshot:
                self.origin_snapshots[row["item_id"]] = snapshot

    def reload_policy(self, path: str | Path | None = None) -> Policy:
        if path is not None:
            self.policy_path = Path(path)
        self.policy = load_policy(self.policy_path)
        return self.policy

    def ingest(self, item: ContentItem, agent_id: Optional[str] = None) -> Dict[str, Any]:
        scan_res = scan(item.text, source=item.source.value)
        rec = self.taint.register(item, scan_res)
        tainted = rec.trust.value == "untrusted"
        top_findings = sorted(
            (f.model_dump() for f in scan_res.findings),
            key=lambda f: int(f.get("weight", 0)),
            reverse=True,
        )[:3]
        self.origin_snapshots[item.id] = {
            "item_id": item.id,
            "source": item.source.value,
            "trust": rec.trust.value,
            "score": scan_res.score,
            "verdict": scan_res.verdict,
            "findings": top_findings,
        }
        set_origin_snapshot(item.id, self.origin_snapshots[item.id])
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
                **_agent_fields(agent_id),
            },
        )
        return {
            "item_id": item.id,
            "trust": rec.trust.value,
            "tainted": tainted,
            "reason": rec.reason,
            "scan": scan_res.model_dump(),
        }

    def issue_canary(self, prefix: str = "CANARY", agent_id: Optional[str] = None) -> str:
        token = self.canaries.issue(prefix=prefix)
        log_event("canary_issued", {"prefix": prefix, **_agent_fields(agent_id)})
        return token

    def scan_output(self, text: str, agent_id: Optional[str] = None) -> LeakResult:
        res = scan_outbound(text, canaries=self.canaries.tokens())
        if res.leaked:
            log_event(
                "outbound_leak",
                {
                    "score": res.score,
                    "canaries_hit": len(res.canaries_hit),
                    "findings": [f.model_dump() for f in res.findings],
                    **_agent_fields(agent_id),
                },
            )
        return res

    def check_action(self, action: ActionRequest, user_task: str = "", agent_id: Optional[str] = None) -> Decision:
        try:
            record_action_id(action.id)
        except sqlite3.IntegrityError as e:
            raise DuplicateActionError(f"Action id '{action.id}' has already been used") from e

        tainted = self.taint.is_tainted(action.origin_ids) if action.origin_ids else False
        risk = score_action(action, tainted=tainted, policy=self.policy, user_task=user_task)

        leak = scan_action_params(action.params, canaries=self.canaries.tokens())
        if leak.leaked:
            leak_risk = 100 if leak.canaries_hit else max(risk, leak.score)
            reasons = [f"Blocked: outbound leak detected ({', '.join(f.rule for f in leak.findings)})."]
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

        rules_fired: List[str] = []
        if decision.outcome == "block":
            if tainted and action.tool in self.policy.privileged_tools:
                rules_fired.append("taint_privileged_block")
            if leak.leaked:
                rules_fired.append("dlp_canary_leak")
            if decision.risk >= 80:
                rules_fired.append("risk_threshold_block")
        elif decision.outcome == "require_approval":
            if action.tool in self.policy.always_require_approval:
                rules_fired.append("always_require_approval")
            if 40 <= decision.risk <= 79:
                rules_fired.append("risk_approval_band")
            if action.tool in self.policy.privileged_tools and not tainted:
                rules_fired.append("privileged_default_approval")
        else:
            rules_fired.append("allowed_by_policy")

        origins = [
            self.origin_snapshots.get(
                oid,
                {
                    "item_id": oid,
                    "source": "unknown",
                    "trust": "untrusted",
                    "score": 0,
                    "verdict": "unknown",
                    "findings": [],
                },
            )
            for oid in action.origin_ids
        ]

        log_event(
            "action_check",
            {
                "action_id": action.id,
                "tool": action.tool,
                "params": action.params,
                "origin_ids": action.origin_ids,
                "origins": origins,
                "rules_fired": rules_fired,
                "tainted": tainted,
                "outcome": decision.outcome,
                "risk": decision.risk,
                "reasons": decision.reasons,
                **_agent_fields(agent_id),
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
        agent_id: Optional[str] = None,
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
        new_status = "approved" if approved else "rejected"
        updated = update_approval(action_id, status=new_status, note=note, token=None)
        log_event(
            "action_approval",
            {"action_id": action_id, "status": new_status, "note": note, **_agent_fields(agent_id)},
        )
        return updated

    def approval_token_for(self, action_id: str) -> Optional[str]:
        rec = self.pending_approvals.get(action_id)
        return rec.get("approval_token") if rec else None

    def list_approvals(self) -> List[Dict[str, Any]]:
        return [{k: v for k, v in rec.items() if k != "approval_token"} for rec in db_list_approvals()]

    def events(self, limit: int = 100) -> List[Dict[str, Any]]:
        return list_events(limit=limit)

    def reset(self) -> None:
        self.taint.clear()
        self.canaries.clear()
        self.pending_approvals.clear()
        self.origin_snapshots.clear()
        clear_action_ids()
        clear_events()
