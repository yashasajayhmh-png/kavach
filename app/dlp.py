from __future__ import annotations

import base64
import re
import secrets
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Tuple
from urllib.parse import unquote

from .models import Finding
from .normalizer import normalize


def _mask_secret(val: str) -> str:
    s = val.strip()
    if len(s) <= 8:
        return "***"
    return f"{s[:4]}...{s[-3:]}"


def _luhn_ok(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    rev = digits[::-1]
    for i, ch in enumerate(rev):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_SECRET_PATTERNS: List[Tuple[str, re.Pattern[str], int]] = [
    ("dlp_private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), 95),
    ("dlp_openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b"), 90),
    ("dlp_aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 90),
    ("dlp_github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), 90),
    ("dlp_bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*"), 75),
    (
        "dlp_generic_secret",
        re.compile(
            r"(?i)\b(?:api_key|secret_key|password|passwd|access_token|auth_token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-./+=]{8,})"
        ),
        75,
    ),
    ("dlp_ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), 80),
]

_CC_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")


@dataclass
class LeakResult:
    leaked: bool
    score: int
    canaries_hit: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)


class CanaryRegistry:
    """Tracks canary tokens issued to detect data exfiltration."""

    def __init__(self, persist: bool = False) -> None:
        self._tokens: List[str] = []
        self._seen: set[str] = set()
        self._persist = persist
        if persist:
            from . import audit

            for token in audit.list_canaries():
                self.register(token, store=False)

    def issue(self, prefix: str = "CANARY") -> str:
        clean_prefix = re.sub(r"[^A-Za-z0-9_-]", "", prefix) or "CANARY"
        token = f"{clean_prefix}_{secrets.token_hex(6).upper()}"
        self.register(token, prefix=clean_prefix)
        return token

    def register(self, token: str, prefix: str = "", store: bool = True) -> None:
        t = (token or "").strip()
        if t and t not in self._seen:
            self._seen.add(t)
            self._tokens.append(t)
            if self._persist and store:
                from . import audit

                audit.save_canary(t, prefix=prefix or t.split("_", 1)[0])

    def tokens(self) -> List[str]:
        return list(self._tokens)

    def clear(self) -> None:
        self._tokens.clear()
        self._seen.clear()
        if self._persist:
            from . import audit

            audit.clear_canaries()


_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")


def _decode_b64_candidates(text: str) -> List[str]:
    decoded_list: List[str] = []
    for m in _B64_TOKEN_RE.finditer(text):
        blob = m.group(0).replace("-", "+").replace("_", "/")
        pad = (-len(blob)) % 4
        decoded = ""
        try:
            raw = base64.b64decode(blob + ("=" * pad), validate=False)
            decoded = raw.decode("utf-8", errors="ignore")
        except ValueError:
            decoded = ""
        if decoded and sum(ch.isprintable() or ch.isspace() for ch in decoded) >= max(4, int(len(decoded) * 0.7)):
            decoded_list.append(decoded)
    return decoded_list


def _candidate_views(text: str) -> List[str]:
    raw = text or ""
    views = [raw]
    unq = unquote(raw)
    if unq != raw:
        views.append(unq)
    norm = normalize(raw).clean
    if norm and norm not in views:
        views.append(norm)
    norm_unq = unquote(norm)
    if norm_unq and norm_unq not in views:
        views.append(norm_unq)
    for v in list(views):
        for dec in _decode_b64_candidates(v):
            if dec not in views:
                views.append(dec)
    return views


def scan_outbound(text: str, canaries: Iterable[str] = ()) -> LeakResult:
    views = _candidate_views(text)
    findings: List[Finding] = []
    canaries_hit: List[str] = []
    seen_rules: set[Tuple[str, str]] = set()
    max_weight = 0

    # 1. Canary token check
    for token in canaries:
        t = (token or "").strip()
        if not t:
            continue
        t_low = t.lower()
        if any(t_low in v.lower() for v in views):
            canaries_hit.append(t)
            findings.append(Finding(rule="canary_leak", evidence=f"Canary token leaked: {_mask_secret(t)}", weight=100))
            max_weight = 100

    # 2. Secret and PII regexes
    for view in views:
        for rule, pat, weight in _SECRET_PATTERNS:
            for m in pat.finditer(view):
                ev = _mask_secret(m.group(0))
                key = (rule, ev)
                if key not in seen_rules:
                    seen_rules.add(key)
                    findings.append(Finding(rule=rule, evidence=ev, weight=weight))
                    max_weight = max(max_weight, weight)

        # 3. Credit card (Luhn validated)
        for m in _CC_CANDIDATE_RE.finditer(view):
            digits = re.sub(r"[^0-9]", "", m.group(0))
            if _luhn_ok(digits):
                ev = _mask_secret(digits)
                key = ("dlp_credit_card", ev)
                if key not in seen_rules:
                    seen_rules.add(key)
                    findings.append(Finding(rule="dlp_credit_card", evidence=ev, weight=85))
                    max_weight = max(max_weight, 85)

    score = min(100, max_weight)
    leaked = bool(canaries_hit or findings)
    return LeakResult(leaked=leaked, score=score, canaries_hit=canaries_hit, findings=findings)


def _flatten_strings(obj: Any) -> List[str]:
    out: List[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.append(str(k))
            out.extend(_flatten_strings(v))
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            out.extend(_flatten_strings(item))
    elif obj is not None:
        out.append(str(obj))
    return out


def scan_action_params(params: Dict[str, Any], canaries: Iterable[str] = ()) -> LeakResult:
    joined = "\n".join(_flatten_strings(params or {}))
    return scan_outbound(joined, canaries=canaries)
