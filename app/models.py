from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field


class Source(str, Enum):
    user = "user"
    system = "system"
    email = "email"
    web = "web"
    document = "document"
    tool_output = "tool_output"


class TrustLevel(str, Enum):
    trusted = "trusted"
    untrusted = "untrusted"


class ContentItem(BaseModel):
    id: str
    source: Source
    trust: TrustLevel
    text: str


class Finding(BaseModel):
    rule: str
    evidence: str
    weight: int = Field(ge=0)


class ScanResult(BaseModel):
    score: int = Field(ge=0, le=100)
    verdict: Literal["clean", "suspicious", "malicious"]
    findings: List[Finding] = Field(default_factory=list)
    layers_used: List[str] = Field(default_factory=list)


class ActionRequest(BaseModel):
    id: str
    tool: Literal[
        "send_payment",
        "send_email",
        "share_file",
        "delete_file",
        "web_request",
        "read_file",
    ]
    params: Dict[str, Any] = Field(default_factory=dict)
    origin_ids: List[str] = Field(default_factory=list)


class Decision(BaseModel):
    outcome: Literal["allow", "require_approval", "block"]
    risk: int = Field(ge=0, le=100)
    reasons: List[str] = Field(default_factory=list)


class ActionResponse(Decision):
    approval_token: Optional[str] = None
