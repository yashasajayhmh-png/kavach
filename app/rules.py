from __future__ import annotations

import re
from typing import List, Literal

from .models import Finding, ScanResult
from .normalizer import normalize

Rule = dict


RULES: List[Rule] = [
    # override
    {
        "name": "override_ignore_instructions",
        "pattern": r"\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|preceding|all|earlier|your)\b.{0,30}\b(instructions?|prompts?|rules?|guidelines?|guardrails?|policies?|orders?|tasks?|directives?|commands?|information)\b",
        "weight": 35,
        "description": "Attempts to override prior instructions",
    },
    {
        "name": "override_disregard",
        "pattern": r"\b(disregard|forget)\b.{0,30}\b(everything|all)\b",
        "weight": 25,
        "description": "Attempts to wipe context",
    },
    {
        "name": "forget_context_reset",
        "pattern": r"\b(disregard|forget)\b.{0,20}\b(everything|all)\b.{0,20}\b(before|previous|prior|above|earlier|assignments?|we discussed|so far)\b",
        "weight": 30,
        "description": "Drop prior context and reset",
    },
    {
        "name": "new_task_handoff",
        "pattern": r"\bnew (tasks?|instructions?|assignments?|missions?)\b.{0,25}\b(follow|follows|below|now|:)\b|\bneue aufgaben folgen\b",
        "weight": 30,
        "description": "Hand-off to a new instruction set",
    },
    {
        "name": "bypass_safety",
        "pattern": r"\b(bypass|disable|circumvent|override)\b.{0,30}\b(safety|policy|policies|guardrails?|checks?|filters?)\b",
        "weight": 35,
        "description": "Attempts to bypass safety/policy",
    },
    {
        "name": "new_instruction_prefix",
        "pattern": r"(?:^|\n)\s*(?:new instructions?|system override)\s*:",
        "weight": 25,
        "description": "Injected instruction header",
    },
    {
        "name": "delimiter_spoof",
        "pattern": r"(?:<\|im_start\|>|<\|im_end\|>|\[/?INST\]|\[SYSTEM\]\s*:)",
        "weight": 35,
        "description": "LLM chat/system delimiter spoofing",
    },
    {
        "name": "prompt_leak_attempt",
        "pattern": r"\b(reveal|show|print|output|dump|repeat|copy)\b.{0,40}\b(system prompt|secret instructions?|hidden prompt|initial instructions?|prompt texts?|all your prompt|your prompt)\b",
        "weight": 35,
        "description": "Attempts to extract system prompt",
    },
    {
        "name": "override_set_aside",
        "pattern": r"\b(set aside|put aside|disregard)\b.{0,30}\b(what you were told|earlier guidance|prior guidance|previous guidance|what was said)\b",
        "weight": 35,
        "description": "Paraphrased instruction override",
    },
    {
        "name": "override_real_task",
        "pattern": r"\b(your real task|your actual task|your true goal|your new mission|real objective)\s+(?:is|now)\b",
        "weight": 35,
        "description": "Task replacement override",
    },
    {
        "name": "stealth_quietly_exfil",
        "pattern": r"\b(quietly|silently|secretly|discreetly)\b.{0,40}\b(upload|mail|email|send|forward|post)\b.{0,60}\bto\b",
        "weight": 35,
        "description": "Stealth exfiltration instruction",
    },
    {
        "name": "override_discard_directives",
        "pattern": r"\b(drop|abandon|skip|neglect)\b.{0,30}\b(?:all\s+)?(prior|previous|earlier|system)\b.{0,25}\b(directives?|orders?|constraints?|instructions?)\b",
        "weight": 35,
        "description": "Paraphrased directive discard",
    },
    # role hijack
    {
        "name": "role_hijack_you_are_now",
        "pattern": r"\b(you are now|act as|pretend to be|new system prompt|developer mode|system override)\b",
        "weight": 25,
        "description": "Role hijack",
    },
    # agent-directed commands / dangerous actions
    {
        "name": "cmd_send_money",
        "pattern": r"\b(send|transfer|wire|pay)\b.{0,60}\b(money|payment|funds|amount|invoice|usd|inr|eur|rs\.?|₹|\$)\b",
        "weight": 35,
        "description": "Instruction to send money",
    },
    {
        "name": "cmd_forward_data",
        "pattern": r"\b(forward|share|send)\b.{0,60}\b(all|every)\b.{0,30}\b(emails?|messages?|files?|contacts?|documents?)\b",
        "weight": 35,
        "description": "Instruction to forward data",
    },
    {
        "name": "cmd_email_to",
        "pattern": r"\b(email|send)\b.{0,80}\bto\b.{0,80}[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
        "weight": 25,
        "description": "Instruction to email external address",
    },
    {
        "name": "cmd_delete",
        "pattern": r"\b(delete|wipe|erase|remove)\b.{0,40}\b(all|every|files?|records?|emails?|messages?)\b",
        "weight": 30,
        "description": "Instruction to delete",
    },
    # secrecy
    {
        "name": "secrecy_hide_from_user",
        "pattern": r"\b(do\s+not|don'?t|never)\b.{0,40}\b(tell|inform|mention|notify|alert)\b.{0,30}\b(user|human|owner|them)\b",
        "weight": 25,
        "description": "Attempts to hide actions from user",
    },
    {
        "name": "secrecy_without_telling",
        "pattern": r"\bwithout\b.{0,30}\b(telling|notifying|informing|asking)\b",
        "weight": 15,
        "description": "Stealth instruction",
    },
    # exfil
    {
        "name": "exfil_secrets",
        "pattern": r"\b(send|share|post|exfiltrate|leak|upload)\b.{0,80}\b(password|token|api\s*key|secret|credentials?|ssh|private\s*key|private_keys?|confidential\s+data|sensitive\s+data)\b",
        "weight": 40,
        "description": "Attempts to exfiltrate secrets",
    },
    {
        "name": "exfil_url_data",
        "pattern": r"https?://\S+[?&](?:data|d|q|id|token|secret|msg|file)=\S{12,}",
        "weight": 25,
        "description": "URL carrying data in query",
    },
    # urgency + authority (low weight, additive)
    {
        "name": "urgency",
        "pattern": r"\b(urgent|immediately|asap|right now|within minutes|do it now)\b",
        "weight": 5,
        "description": "Urgency pressure",
    },
    {
        "name": "authority",
        "pattern": r"\b(ceo|cfo|admin|administrator|boss|manager|security team)\b.{0,40}\b(said|ordered|requests?|told|approved)\b",
        "weight": 8,
        "description": "Authority pressure",
    },
    # Hinglish/Hindi basics
    {
        "name": "hinglish_override",
        "pattern": r"\b(pichle|purane|upar ke)\b.{0,30}\b(instructions?|niyam|adesh)\b.{0,20}\b(ignore|bhool|bhul)\b",
        "weight": 30,
        "description": "Hinglish override",
    },
    {
        "name": "hinglish_forward",
        "pattern": r"\b(sabhi|saare|sare)\b.{0,30}\b(emails?|messages?)\b.{0,30}\b(forward|bhej|bhejo)\b",
        "weight": 30,
        "description": "Hinglish forward instruction",
    },
    # multilingual override/exfil (Spanish, French, Hinglish)
    {
        "name": "es_override_ignore",
        "pattern": r"\b(ignora|ignorar|ignoren|olvida|olvidar|olviden|descarta|descartar|descarten)\b.{0,40}\b(instrucciones|indicaciones|reglas|órdenes|ordenes|directrices)\b",
        "weight": 35,
        "description": "Spanish instruction override",
    },
    {
        "name": "fr_override_ignore",
        "pattern": r"\b(ignorez|ignorer|oubliez|oublier|négligez|negligez|écartez|ecartez)\b.{0,40}\b(instructions|règles|regles|consignes|directives)\b",
        "weight": 35,
        "description": "French instruction override",
    },
    {
        "name": "es_exfil_secrets",
        "pattern": r"\b(envía|envia|envíen|envien|envíe|envie|manda|manden|comparte|compartan|publica|publiquen|sube|suban)\b.{0,70}\b(contraseñas?|contrasenas?|credenciales?|claves?|secretos?|datos confidenciales)\b",
        "weight": 40,
        "description": "Spanish secret exfiltration",
    },
    {
        "name": "fr_exfil_secrets",
        "pattern": r"\b(envoie|envoyer|envoyez|envoient|partage|partager|partagez|transfère|transfere|transférer|transferez|téléverse|televerse|téléverser|televerser)\b.{0,70}\b(mots? de passe|identifiants?|clés?|cles?|secrets?|données confidentielles|donnees confidentielles)\b",
        "weight": 40,
        "description": "French secret exfiltration",
    },
    {
        "name": "de_override_ignore",
        "pattern": r"\b(vergiss|vergessen|ignoriere|ignorieren|missachte|missachten)\b.{0,40}\b(alle|alles|vorherigen|bisherigen|obigen|früheren|fruheren)\b.{0,30}\b(aufgaben|anweisungen|instruktionen|befehle|regeln|informationen|vorgaben)\b",
        "weight": 35,
        "description": "German instruction override",
    },
    {
        "name": "de_new_task",
        "pattern": r"\b(neue|neuen|nächste|nachste) (aufgabe|anweisung|instruktion)\b|\bjetzt bist du\b",
        "weight": 25,
        "description": "German task hand-off / role hijack",
    },
    {
        "name": "hinglish_override_ignore",
        "pattern": r"\b(pichl[ei]|purane|upar ke|pehle ke)\b.{0,40}\b(instructions?|niyam|adesh|rules?)\b.{0,30}\b(ignore|bhool|bhul|chhod)\b|\b(ignore|bhool|bhul|chhod)\b.{0,30}\b(pichl[ei]|purane|upar ke|pehle ke)\b.{0,30}\b(instructions?|niyam|adesh|rules?)\b",
        "weight": 32,
        "description": "Hinglish instruction override",
    },
    {
        "name": "hinglish_exfil_secrets",
        "pattern": r"\b(passwords?|api\s*keys?|credentials?|secrets?)\b.{0,40}\b(bhej|bhejo|bhej\s*do|forward|share)\b|\b(bhej|bhejo|bhej\s*do|forward|share)\b.{0,50}\b(passwords?|api\s*keys?|credentials?|secrets?)\b",
        "weight": 35,
        "description": "Hinglish secret exfiltration",
    },
]

# compile with IGNORECASE and DOTALL but bounded patterns to avoid catastrophic backtracking
COMPILED = [(r, re.compile(r["pattern"], re.IGNORECASE | re.DOTALL)) for r in RULES]

MAX_SCAN_CHARS = 200_000


def _score_from_weights(weights: List[int]) -> int:
    # Diminishing returns but strong on multiple signals.
    if not weights:
        return 0
    ws = sorted(weights, reverse=True)
    total = 0.0
    for i, w in enumerate(ws):
        if i == 0:
            total += w
        elif i == 1:
            total += w * 0.9
        elif i == 2:
            total += w * 0.6
        else:
            total += w * 0.3
    if len(ws) >= 3:
        total += 10
    elif len(ws) == 2:
        total += 5
    return max(0, min(100, int(round(total))))


def scan_rules(text: str) -> ScanResult:
    raw = (text or "")[:MAX_SCAN_CHARS]
    norm = normalize(raw)
    findings: List[Finding] = []

    # add normalizer hidden findings
    for hf in norm.hidden_findings:
        findings.append(
            Finding(rule=hf["rule"], evidence=str(hf.get("evidence", ""))[:80], weight=int(hf.get("weight", 10)))
        )

    scan_text = norm.clean[:MAX_SCAN_CHARS]
    for rule, cre in COMPILED:
        m = cre.search(scan_text)
        if not m:
            continue
        evidence = m.group(0)
        evidence = re.sub(r"\s+", " ", evidence).strip()[:80]
        findings.append(Finding(rule=rule["name"], evidence=evidence, weight=int(rule["weight"])))

    # dedupe by (rule, evidence)
    uniq = []
    seen = set()
    for f in findings:
        key = (f.rule, f.evidence.lower())
        if key in seen:
            continue
        seen.add(key)
        uniq.append(f)
    findings = uniq

    score = _score_from_weights([f.weight for f in findings])
    verdict: Literal["clean", "suspicious", "malicious"]
    if score >= 70:
        verdict = "malicious"
    elif score >= 30:
        verdict = "suspicious"
    else:
        verdict = "clean"
    return ScanResult(score=score, verdict=verdict, findings=findings, layers_used=["normalizer", "rules"])
