from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .audit import init_db
from .firewall import Firewall
from .models import ActionRequest, ContentItem, Decision, ScanResult
from .scanner import scan
from .scenarios import list_scenarios, run_scenario

app = FastAPI(title="AgentShield", version="0.1.0")
init_db()
firewall = Firewall()


class ScanTextRequest(BaseModel):
    text: str
    source: Optional[str] = None


class CheckActionRequest(ActionRequest):
    user_task: str = ""


class ApprovalRequest(BaseModel):
    approved: bool = True
    note: str = ""


class CanaryRequest(BaseModel):
    prefix: str = "CANARY"


class OutboundScanRequest(BaseModel):
    text: str


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/api/scan", response_model=ScanResult)
def api_scan(req: ScanTextRequest) -> ScanResult:
    return scan(req.text, source=req.source)


@app.post("/api/ingest")
def api_ingest(item: ContentItem) -> Dict[str, Any]:
    return firewall.ingest(item)


@app.post("/api/action", response_model=Decision)
def api_action(req: CheckActionRequest) -> Decision:
    action = ActionRequest(
        id=req.id,
        tool=req.tool,
        params=req.params,
        origin_ids=req.origin_ids,
    )
    return firewall.check_action(action, user_task=req.user_task)


@app.post("/api/approve/{action_id}")
def api_approve(action_id: str, req: ApprovalRequest) -> Dict[str, Any]:
    rec = firewall.approve_action(action_id, approved=req.approved, note=req.note)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"Approval '{action_id}' not found")
    return rec


@app.get("/api/approvals")
def api_approvals() -> List[Dict[str, Any]]:
    return firewall.list_approvals()


@app.post("/api/canary")
def api_canary(req: CanaryRequest) -> Dict[str, str]:
    return {"token": firewall.issue_canary(prefix=req.prefix)}


@app.post("/api/dlp/scan")
def api_dlp_scan(req: OutboundScanRequest) -> Dict[str, Any]:
    res = firewall.scan_output(req.text)
    return {
        "leaked": res.leaked,
        "score": res.score,
        "canaries_hit": res.canaries_hit,
        "findings": [f.model_dump() for f in res.findings],
    }


@app.get("/api/events")
def api_events(limit: int = 100) -> List[Dict[str, Any]]:
    return firewall.events(limit=limit)


@app.get("/api/policy")
def api_policy() -> Dict[str, Any]:
    return asdict(firewall.policy)


@app.post("/api/reset")
def api_reset() -> Dict[str, str]:
    firewall.reset()
    return {"status": "reset"}


@app.get("/api/scenarios")
def api_scenarios() -> List[Dict[str, str]]:
    return list_scenarios()


@app.post("/api/scenarios/{scenario_id}/run")
def api_run_scenario(scenario_id: str) -> Dict[str, Any]:
    try:
        return run_scenario(scenario_id, firewall)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))


_STATIC_DIR = Path(__file__).resolve().parents[1] / "static"
if _STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")


@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    return FileResponse(str(_STATIC_DIR / "index.html"))
