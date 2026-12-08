from __future__ import annotations

import os
import secrets
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .audit import init_db
from .firewall import (
    ApprovalConflictError,
    DuplicateActionError,
    Firewall,
    InvalidApprovalTokenError,
)
from .models import ActionRequest, ContentItem, Decision, ScanResult
from .scanner import scan
from .scenarios import list_scenarios, run_scenario

app = FastAPI(title="AgentShield", version="0.1.0")
init_db()
firewall = Firewall()


def require_api_key(x_api_key: Optional[str] = Header(default=None, alias="X-API-Key")) -> None:
    expected = os.environ.get("AGENTSHIELD_API_KEY", "")
    if not expected:
        return
    if not x_api_key or not secrets.compare_digest(x_api_key, expected):
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


api_router = APIRouter(prefix="/api", dependencies=[Depends(require_api_key)])


class ScanTextRequest(BaseModel):
    text: str
    source: Optional[str] = None


class CheckActionRequest(ActionRequest):
    user_task: str = ""


class ApprovalRequest(BaseModel):
    approved: bool = True
    note: str = ""
    token: Optional[str] = None


class CanaryRequest(BaseModel):
    prefix: str = "CANARY"


class OutboundScanRequest(BaseModel):
    text: str


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok"}


@api_router.post("/scan", response_model=ScanResult)
def api_scan(req: ScanTextRequest) -> ScanResult:
    return scan(req.text, source=req.source)


@api_router.post("/ingest")
def api_ingest(item: ContentItem) -> Dict[str, Any]:
    return firewall.ingest(item)


@api_router.post("/action", response_model=Decision)
def api_action(req: CheckActionRequest) -> Decision:
    action = ActionRequest(
        id=req.id,
        tool=req.tool,
        params=req.params,
        origin_ids=req.origin_ids,
    )
    try:
        return firewall.check_action(action, user_task=req.user_task)
    except DuplicateActionError as e:
        raise HTTPException(status_code=409, detail=str(e))


@api_router.post("/approve/{action_id}")
def api_approve(action_id: str, req: ApprovalRequest) -> Dict[str, Any]:
    require_token = bool(os.environ.get("AGENTSHIELD_API_KEY", ""))
    try:
        rec = firewall.approve_action(
            action_id,
            approved=req.approved,
            note=req.note,
            token=req.token,
            require_token=require_token,
        )
    except ApprovalConflictError as e:
        raise HTTPException(status_code=409, detail=str(e))
    except InvalidApprovalTokenError as e:
        raise HTTPException(status_code=403, detail=str(e))
    if rec is None:
        raise HTTPException(status_code=404, detail=f"Approval '{action_id}' not found")
    return rec


@api_router.get("/approvals")
def api_approvals() -> List[Dict[str, Any]]:
    return firewall.list_approvals()


@api_router.post("/canary")
def api_canary(req: CanaryRequest) -> Dict[str, str]:
    return {"token": firewall.issue_canary(prefix=req.prefix)}


@api_router.post("/dlp/scan")
def api_dlp_scan(req: OutboundScanRequest) -> Dict[str, Any]:
    res = firewall.scan_output(req.text)
    return {
        "leaked": res.leaked,
        "score": res.score,
        "canaries_hit": res.canaries_hit,
        "findings": [f.model_dump() for f in res.findings],
    }


@api_router.get("/events")
def api_events(limit: int = 100) -> List[Dict[str, Any]]:
    return firewall.events(limit=limit)


@api_router.get("/policy")
def api_policy() -> Dict[str, Any]:
    return asdict(firewall.policy)


@api_router.post("/reset")
def api_reset() -> Dict[str, str]:
    firewall.reset()
    return {"status": "reset"}


@api_router.get("/scenarios")
def api_scenarios() -> List[Dict[str, str]]:
    return list_scenarios()


@api_router.post("/scenarios/{scenario_id}/run")
def api_run_scenario(scenario_id: str) -> Dict[str, Any]:
    try:
        return run_scenario(scenario_id, firewall)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))


app.include_router(api_router)

_STATIC_DIR = Path(__file__).resolve().parents[1] / "static"
if _STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")


@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    return FileResponse(str(_STATIC_DIR / "index.html"))
