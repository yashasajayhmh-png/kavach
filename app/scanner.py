from __future__ import annotations

import re
from typing import Any, Dict, List, Literal, Optional

from .llm_judge import judge_text
from .models import Finding, ScanResult
from .rules import RULES, scan_rules

_RULE_MAP = {rule["name"]: rule for rule in RULES}
_ZERO_WIDTH_RE = re.compile("[\u200b\u200c\u200d\u2060\ufeff]")
_B64_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def _verdict_for_score(score: int) -> Literal["clean", "suspicious", "malicious"]:
    if score >= 70:
        return "malicious"
    if score >= 30:
        return "suspicious"
    return "clean"


def scan(text: str, source: str | None = None) -> ScanResult:
    # rules + normalizer
    rule_result = scan_rules(text)
    layers = list(rule_result.layers_used)
    findings = list(rule_result.findings)
    score = rule_result.score

    judge = judge_text(text)
    if judge is not None:
        layers.append("llm_judge")
        j_score = int(round(float(judge.get("confidence", 0.0)) * 100))
        injection = bool(judge.get("injection", False))
        reason = str(judge.get("reason", ""))[:80]
        if injection:
            # judge can raise score, never lower
            score = max(score, j_score)
            findings.append(
                Finding(rule="llm_judge", evidence=reason or "judge flagged injection", weight=min(100, j_score))
            )
        else:
            # record but do not lower
            findings.append(Finding(rule="llm_judge_clean", evidence=reason or "judge saw no injection", weight=0))

    # cap and verdict
    score = max(0, min(100, score))
    verdict = _verdict_for_score(score)
    # dedupe findings by rule+evidence
    uniq = []
    seen = set()
    for f in findings:
        k = (f.rule, f.evidence.lower())
        if k in seen:
            continue
        seen.add(k)
        uniq.append(f)
    return ScanResult(score=score, verdict=verdict, findings=uniq, layers_used=layers)


def _literal_span(text: str, evidence: str) -> Optional[tuple[int, int]]:
    parts = [re.escape(part) for part in evidence.split() if part]
    if not parts:
        return None
    pattern = re.compile(r"\s+".join(parts), re.IGNORECASE)
    match = pattern.search(text)
    return match.span() if match else None


def sanitize(text: str) -> Dict[str, Any]:
    """Replace detected injection spans with [REDACTED:<rule>] markers."""
    source = text or ""
    result = scan_rules(source)
    rules_present = {f.rule for f in result.findings}

    safe = _ZERO_WIDTH_RE.sub("", source) if "hidden_zero_width" in rules_present else source

    spans: List[tuple[int, int, int, str, str]] = []
    for finding in result.findings:
        rule = finding.rule
        if rule in _RULE_MAP:
            span = _literal_span(safe, finding.evidence)
            if span is None:
                match = re.compile(_RULE_MAP[rule]["pattern"], re.IGNORECASE | re.DOTALL).search(safe)
                span = match.span() if match else None
            if span is not None:
                spans.append((span[0], span[1], finding.weight, rule, safe[span[0] : span[1]]))
        elif rule == "hidden_html_comment":
            for match in re.finditer(r"<!--.*?-->", safe, re.DOTALL):
                spans.append((match.start(), match.end(), finding.weight, rule, match.group(0)))
        elif rule == "hidden_base64_payload":
            for match in _B64_BLOB_RE.finditer(safe):
                spans.append((match.start(), match.end(), finding.weight, rule, match.group(0)))

    spans.sort(key=lambda item: (item[0], -item[2]))
    merged: List[tuple[int, int, int, str, str]] = []
    for start, end, weight, rule, evidence in spans:
        if merged and start < merged[-1][1]:
            prev_start, prev_end, prev_weight, prev_rule, _ = merged[-1]
            new_end = max(prev_end, end)
            if weight > prev_weight:
                merged[-1] = (prev_start, new_end, weight, rule, safe[prev_start:new_end])
            else:
                merged[-1] = (prev_start, new_end, prev_weight, prev_rule, safe[prev_start:new_end])
        else:
            merged.append((start, end, weight, rule, evidence))

    pieces: List[str] = []
    redactions: List[Dict[str, str]] = []
    cursor = 0
    for start, end, _weight, rule, evidence in merged:
        pieces.append(safe[cursor:start])
        pieces.append(f"[REDACTED:{rule}]")
        redactions.append({"rule": rule, "evidence": evidence.strip()[:80]})
        cursor = end
    pieces.append(safe[cursor:])

    return {
        "safe_text": "".join(pieces),
        "redactions": redactions,
        "verdict": result.verdict,
        "score": result.score,
    }
