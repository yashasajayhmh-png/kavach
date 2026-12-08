from __future__ import annotations

from typing import Optional

from .llm_judge import judge_text, PROMPT_TEMPLATE
from .models import Finding, ScanResult
from .rules import scan_rules


def _verdict_for_score(score: int) -> str:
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
            findings.append(Finding(rule="llm_judge", evidence=reason or "judge flagged injection", weight=min(100, j_score)))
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
