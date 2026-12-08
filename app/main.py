from __future__ import annotations

import json
import logging
import math
import os
import secrets
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.exceptions import HTTPException as StarletteHTTPException

from .audit import _connect, init_db, list_events_paginated
from .firewall import (
    ApprovalConflictError,
    DuplicateActionError,
    Firewall,
    InvalidApprovalTokenError,
)
from .models import ActionRequest, ActionResponse, ContentItem, Decision, ScanResult
from .scanner import scan
from .scenarios import list_scenarios, run_scenario

MAX_BODY_BYTES = 256 * 1024
_rate_buckets: Dict[str, tuple[float, float]] = {}
_last_rate_limit: Optional[int] = None


def _check_rate_limit(ip: str) -> Optional[int]:
    global _last_rate_limit
    try:
        rate = int(os.environ.get("AGENTSHIELD_RATE_LIMIT", "60"))
    except ValueError:
        rate = 60
    if rate <= 0:
        return None
    now = time.monotonic()
    if _last_rate_limit != rate:
        _rate_buckets.clear()
        _last_rate_limit = rate
    tokens, last = _rate_buckets.get(ip, (float(rate), now))
    refill_per_sec = rate / 60.0
    tokens = min(float(rate), tokens + (now - last) * refill_per_sec)
    if tokens >= 1.0:
        _rate_buckets[ip] = (tokens - 1.0, now)
        return None
    _rate_buckets[ip] = (tokens, now)
    return max(1, math.ceil((1.0 - tokens) / refill_per_sec))

logger = logging.getLogger("agentshield")
if not logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(_handler)
logger.setLevel(logging.INFO)

app = FastAPI(title="AgentShield", version="0.1.0")
init_db()
firewall = Firewall()


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": {"code": exc.status_code, "message": str(exc.detail)}},
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    return JSONResponse(
        status_code=500,
        content={"error": {"code": 500, "message": "Internal server error"}},
    )


@app.middleware("http")
async def body_limit_and_logging_middleware(request: Request, call_next: Any) -> Any:
    t0 = time.perf_counter()

    if request.url.path != "/api/health":
        ip = request.client.host if request.client else "unknown"
        retry_after = _check_rate_limit(ip)
        if retry_after is not None:
            res = JSONResponse(
                status_code=429,
                headers={"Retry-After": str(retry_after)},
                content={"error": {"code": 429, "message": "Rate limit exceeded"}},
            )
            ms = round((time.perf_counter() - t0) * 1000, 2)
            logger.info(json.dumps({"method": request.method, "path": request.url.path, "status": 429, "ms": ms}))
            return res

    cl = request.headers.get("content-length")
    if cl is not None:
        try:
            if int(cl) > MAX_BODY_BYTES:
                res = JSONResponse(
                    status_code=413,
                    content={"error": {"code": 413, "message": "Request body exceeds 256 KB limit"}},
                )
                ms = round((time.perf_counter() - t0) * 1000, 2)
                logger.info(json.dumps({"method": request.method, "path": request.url.path, "status": 413, "ms": ms}))
                return res
        except ValueError:
            pass

    chunks: List[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > MAX_BODY_BYTES:
            res = JSONResponse(
                status_code=413,
                content={"error": {"code": 413, "message": "Request body exceeds 256 KB limit"}},
            )
            ms = round((time.perf_counter() - t0) * 1000, 2)
            logger.info(json.dumps({"method": request.method, "path": request.url.path, "status": 413, "ms": ms}))
            return res
        chunks.append(chunk)
    request._body = b"".join(chunks)

    response = await call_next(request)
    ms = round((time.perf_counter() - t0) * 1000, 2)
    logger.info(json.dumps({"method": request.method, "path": request.url.path, "status": response.status_code, "ms": ms}))
    return response


def require_api_key(x_api_key: Optional[str] = Header(default=None, alias="X-API-Key")) -> None:
    expected = os.environ.get("AGENTSHIELD_API_KEY", "")
    if not expected:
        if os.environ.get("AGENTSHIELD_DEV") == "1":
            return
        raise HTTPException(
            status_code=503,
            detail="AGENTSHIELD_API_KEY is not configured (set AGENTSHIELD_DEV=1 for local dev)",
        )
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
    try:
        conn = _connect()
        try:
            conn.execute("SELECT 1").fetchone()
        finally:
            conn.close()
    except Exception as e:
        raise HTTPException(status_code=503, detail=f"Database unavailable: {e}")
    return {"status": "ok"}


@api_router.post("/scan", response_model=ScanResult)
def api_scan(req: ScanTextRequest) -> ScanResult:
    return scan(req.text, source=req.source)


@api_router.post("/ingest")
def api_ingest(item: ContentItem) -> Dict[str, Any]:
    return firewall.ingest(item)


@api_router.post("/action", response_model=ActionResponse, response_model_exclude_none=True)
def api_action(req: CheckActionRequest) -> ActionResponse:
    action = ActionRequest(
        id=req.id,
        tool=req.tool,
        params=req.params,
        origin_ids=req.origin_ids,
    )
    try:
        decision = firewall.check_action(action, user_task=req.user_task)
    except DuplicateActionError as e:
        raise HTTPException(status_code=409, detail=str(e))
    token = None
    if decision.outcome == "require_approval":
        token = firewall.approval_token_for(action.id)
    return ActionResponse(**decision.model_dump(), approval_token=token)


@api_router.post("/approve/{action_id}")
def api_approve(action_id: str, req: ApprovalRequest) -> Dict[str, Any]:
    try:
        rec = firewall.approve_action(
            action_id,
            approved=req.approved,
            note=req.note,
            token=req.token,
            require_token=True,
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
def api_events(
    limit: int = 100,
    before_id: Optional[int] = None,
    legacy: int = 0,
) -> Any:
    clamped = max(1, min(500, int(limit)))
    if legacy:
        return firewall.events(limit=clamped)
    return list_events_paginated(limit=clamped, before_id=before_id)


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
