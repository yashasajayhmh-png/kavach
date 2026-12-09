from __future__ import annotations

import json
import logging
import math
import os
import secrets
import time
import uuid
from collections import deque
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.exceptions import HTTPException as StarletteHTTPException

from .audit import _connect, _release, aggregate_event_counts, init_db, list_events, list_events_paginated
from .firewall import (
    ApprovalConflictError,
    DuplicateActionError,
    Firewall,
    InvalidApprovalTokenError,
)
from .models import ActionRequest, ActionResponse, ContentItem, Decision, ScanResult
from .scanner import sanitize, scan
from .scenarios import list_scenarios, run_scenario

MAX_BODY_BYTES = 256 * 1024
_STARTED_AT = time.monotonic()
_LATENCY_WINDOW = 500
_latencies: deque[float] = deque(maxlen=_LATENCY_WINDOW)
_rate_buckets: Dict[str, tuple[float, float]] = {}
_last_rate_limit: Optional[int] = None


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = int(round((pct / 100.0) * (len(ordered) - 1)))
    idx = max(0, min(len(ordered) - 1, idx))
    return round(ordered[idx], 2)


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


def _request_id_headers(request: Request) -> Dict[str, str]:
    request_id = getattr(request.state, "request_id", None)
    return {"X-Request-ID": request_id} if request_id else {}


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        headers=_request_id_headers(request),
        content={"error": {"code": exc.status_code, "message": str(exc.detail)}},
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    return JSONResponse(
        status_code=500,
        headers=_request_id_headers(request),
        content={"error": {"code": 500, "message": "Internal server error"}},
    )


@app.middleware("http")
async def body_limit_and_logging_middleware(request: Request, call_next: Any) -> Any:
    t0 = time.perf_counter()
    request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex
    request.state.request_id = request_id

    def log(status: int) -> None:
        ms = round((time.perf_counter() - t0) * 1000, 2)
        _latencies.append(ms)
        logger.info(
            json.dumps(
                {
                    "request_id": request_id,
                    "method": request.method,
                    "path": request.url.path,
                    "status": status,
                    "ms": ms,
                }
            )
        )

    def error_response(
        status: int,
        message: str,
        headers: Optional[Dict[str, str]] = None,
    ) -> JSONResponse:
        response_headers = {"X-Request-ID": request_id}
        if headers:
            response_headers.update(headers)
        return JSONResponse(
            status_code=status,
            headers=response_headers,
            content={"error": {"code": status, "message": message}},
        )

    if request.url.path not in ("/api/health", "/api/v1/health"):
        ip = request.client.host if request.client else "unknown"
        retry_after = _check_rate_limit(ip)
        if retry_after is not None:
            res = error_response(429, "Rate limit exceeded", {"Retry-After": str(retry_after)})
            log(429)
            return res

    cl = request.headers.get("content-length")
    if cl is not None:
        try:
            if int(cl) > MAX_BODY_BYTES:
                res = error_response(413, "Request body exceeds 256 KB limit")
                log(413)
                return res
        except ValueError:
            pass

    chunks: List[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > MAX_BODY_BYTES:
            res = error_response(413, "Request body exceeds 256 KB limit")
            log(413)
            return res
        chunks.append(chunk)
    request._body = b"".join(chunks)

    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    log(response.status_code)
    return response


_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    ),
}


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next: Any) -> Any:
    response = await call_next(request)
    for name, value in _SECURITY_HEADERS.items():
        response.headers[name] = value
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


api_router = APIRouter(dependencies=[Depends(require_api_key)])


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


class ApprovalRecord(BaseModel):
    action: ActionRequest
    decision: Decision
    user_task: str = ""
    status: str
    note: str = ""


class EventItem(BaseModel):
    id: int
    ts: str
    kind: str
    payload: Dict[str, Any]


class EventPage(BaseModel):
    items: List[EventItem]
    next_before_id: Optional[int] = None


class PolicyResponse(BaseModel):
    privileged_tools: List[str]
    limits: Dict[str, Any]
    allowed_domains: List[str]
    always_require_approval: List[str]
    blocked_domains: List[str]


@app.get("/api/health", summary="Health check")
def health() -> Dict[str, str]:
    try:
        conn = _connect()
        try:
            conn.execute("SELECT 1").fetchone()
        finally:
            _release(conn)
    except Exception as e:
        raise HTTPException(status_code=503, detail=f"Database unavailable: {e}") from e
    return {"status": "ok"}


@app.get("/api/v1/health", summary="Health check (v1)")
def health_v1() -> Dict[str, str]:
    return health()


@api_router.post("/scan", response_model=ScanResult, summary="Scan text for prompt injection")
def api_scan(req: ScanTextRequest) -> ScanResult:
    return scan(req.text, source=req.source)


@api_router.post("/ingest", summary="Scan and register an untrusted content item")
def api_ingest(item: ContentItem) -> Dict[str, Any]:
    result = firewall.ingest(item)
    result["safe_text"] = sanitize(item.text)["safe_text"]
    return result


@api_router.post("/sanitize", summary="Redact detected injection spans")
def api_sanitize(req: ScanTextRequest) -> Dict[str, Any]:
    return sanitize(req.text)


@api_router.post(
    "/action",
    response_model=ActionResponse,
    response_model_exclude_none=True,
    summary="Evaluate a proposed agent action",
)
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
        raise HTTPException(status_code=409, detail=str(e)) from e
    token = None
    if decision.outcome == "require_approval":
        token = firewall.approval_token_for(action.id)
    return ActionResponse(**decision.model_dump(), approval_token=token)


@api_router.post("/approve/{action_id}", summary="Approve or reject a pending action")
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
        raise HTTPException(status_code=409, detail=str(e)) from e
    except InvalidApprovalTokenError as e:
        raise HTTPException(status_code=403, detail=str(e)) from e
    if rec is None:
        raise HTTPException(status_code=404, detail=f"Approval '{action_id}' not found")
    return rec


@api_router.get("/approvals", response_model=List[ApprovalRecord], summary="List approval records")
def api_approvals() -> List[Dict[str, Any]]:
    return firewall.list_approvals()


@api_router.post("/canary", summary="Issue a canary token")
def api_canary(req: CanaryRequest) -> Dict[str, str]:
    return {"token": firewall.issue_canary(prefix=req.prefix)}


@api_router.post("/dlp/scan", summary="Scan outbound text for leaks")
def api_dlp_scan(req: OutboundScanRequest) -> Dict[str, Any]:
    res = firewall.scan_output(req.text)
    return {
        "leaked": res.leaked,
        "score": res.score,
        "canaries_hit": res.canaries_hit,
        "findings": [f.model_dump() for f in res.findings],
    }


@api_router.get("/events", response_model=Union[EventPage, List[EventItem]], summary="List audit events")
def api_events(
    limit: int = 100,
    before_id: Optional[int] = None,
    legacy: int = 0,
) -> Any:
    clamped = max(1, min(500, int(limit)))
    if legacy:
        return firewall.events(limit=clamped)
    return list_events_paginated(limit=clamped, before_id=before_id)


@api_router.get("/metrics", summary="Aggregate event counts and request latency")
def api_metrics() -> Dict[str, Any]:
    counts = aggregate_event_counts()
    return {
        "uptime_seconds": round(time.monotonic() - _STARTED_AT, 3),
        "requests": len(_latencies),
        "latency_ms": {
            "p50": _percentile(list(_latencies), 50),
            "p95": _percentile(list(_latencies), 95),
        },
        "events_by_kind": counts["events_by_kind"],
        "actions_by_outcome": counts["actions_by_outcome"],
    }


@api_router.get("/trace/{action_id}", summary="Explain a recorded action decision")
def api_trace(action_id: str) -> Dict[str, Any]:
    events = list_events(limit=1000, kind="action_check")
    event = next((e for e in events if e["payload"].get("action_id") == action_id), None)
    if event is None:
        raise HTTPException(status_code=404, detail=f"Action '{action_id}' not found")
    payload = event["payload"]
    action = {
        "id": payload.get("action_id"),
        "tool": payload.get("tool"),
        "params": payload.get("params", {}),
        "origin_ids": payload.get("origin_ids", []),
    }
    decision = {
        "outcome": payload.get("outcome"),
        "risk": payload.get("risk"),
        "reasons": payload.get("reasons", []),
    }
    return {
        "action": action,
        "decision": decision,
        "chain": payload.get("origins", []),
        "rules_fired": payload.get("rules_fired", []),
        "summary": f"{action['tool']} -> {decision['outcome']} (risk {decision['risk']})",
    }


@api_router.get("/policy", response_model=PolicyResponse, summary="Read the active policy")
def api_policy() -> Dict[str, Any]:
    return asdict(firewall.policy)


@api_router.post("/reset", summary="Clear in-memory state and audit records")
def api_reset() -> Dict[str, str]:
    firewall.reset()
    return {"status": "reset"}


@api_router.get("/scenarios", summary="List built-in attack scenarios")
def api_scenarios() -> List[Dict[str, str]]:
    return list_scenarios()


@api_router.post("/scenarios/{scenario_id}/run", summary="Run a built-in attack scenario")
def api_run_scenario(scenario_id: str) -> Dict[str, Any]:
    try:
        return run_scenario(scenario_id, firewall)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e


app.include_router(api_router, prefix="/api")
app.include_router(api_router, prefix="/api/v1")

_STATIC_DIR = Path(__file__).resolve().parents[1] / "static"
if _STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")


@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    return FileResponse(str(_STATIC_DIR / "index.html"))
