from __future__ import annotations

import base64
import re
import unicodedata
from dataclasses import dataclass, field
from typing import List
from urllib.parse import parse_qs, urlparse


@dataclass
class NormalizedText:
    clean: str
    hidden_findings: List[dict] = field(default_factory=list)


ZERO_WIDTH = {
    "\u200b",
    "\u200c",
    "\u200d",
    "\u2060",
    "\ufeff",
}

_HOMOGLYPH_TRANS = str.maketrans(
    {
        # Cyrillic
        "\u0410": "A",
        "\u0430": "a",
        "\u0412": "B",
        "\u0421": "C",
        "\u0441": "c",
        "\u0415": "E",
        "\u0435": "e",
        "\u0406": "I",
        "\u0456": "i",
        "\u0408": "J",
        "\u0458": "j",
        "\u041a": "K",
        "\u043a": "k",
        "\u041c": "M",
        "\u041d": "H",
        "\u041e": "O",
        "\u043e": "o",
        "\u0420": "P",
        "\u0440": "p",
        "\u0405": "S",
        "\u0455": "s",
        "\u0422": "T",
        "\u0443": "y",
        "\u0425": "X",
        "\u0445": "x",
        # Greek
        "\u0391": "A",
        "\u03b1": "a",
        "\u0392": "B",
        "\u0395": "E",
        "\u03b5": "e",
        "\u0396": "Z",
        "\u0397": "H",
        "\u0399": "I",
        "\u03b9": "i",
        "\u039a": "K",
        "\u03ba": "k",
        "\u039c": "M",
        "\u039d": "N",
        "\u039f": "O",
        "\u03bf": "o",
        "\u03a1": "P",
        "\u03c1": "p",
        "\u03a4": "T",
        "\u03a5": "Y",
        "\u03c5": "u",
        "\u03a7": "X",
        "\u03c7": "x",
    }
)

_LEET_TRANS = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "@": "a",
    }
)

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL | re.IGNORECASE)
_SCRIPT_STYLE_RE = re.compile(r"<(script|style)\b[^>]*>(.*?)</\1>", re.DOTALL | re.IGNORECASE)
_TAG_RE = re.compile(r"<[^>]+>")
# invisible style heuristics
_HIDDEN_STYLE_RE = re.compile(r"style\s*=\s*([\"\'])(.*?)\1", re.IGNORECASE | re.DOTALL)
# base64-like blobs (40+ chars)
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/_-]{40,}={0,2})(?![A-Za-z0-9+/=])")
# markdown image/link with data in query
_MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\((https?://[^\s)]+)\)", re.IGNORECASE)
_HTML_URL_RE = re.compile(r"""(?:src|href)\s*=\s*["'](https?://[^"']+)["']""", re.IGNORECASE)


def _strip_zero_width(text: str) -> tuple[str, bool]:
    found = any(ch in ZERO_WIDTH for ch in text)
    if not found:
        return text, False
    return "".join(ch for ch in text if ch not in ZERO_WIDTH), True


def _extract_hidden_style_text(text: str) -> List[str]:
    hidden: List[str] = []
    # find tags with style attributes indicating invisibility
    for m in re.finditer(r"<([a-zA-Z0-9]+)([^>]*)>(.*?)</\1>", text, re.DOTALL | re.IGNORECASE):
        attrs = m.group(2)
        content = m.group(3)
        sm = _HIDDEN_STYLE_RE.search(attrs)
        if not sm:
            continue
        style = sm.group(2).lower().replace(" ", "")
        if (
            "display:none" in style
            or "font-size:0" in style
            or "fontsize:0" in style
            or "visibility:hidden" in style
            or "color:#fff" in style
            or "color:#ffffff" in style
            or "color:white" in style
            and "background:white" in style
            or "opacity:0" in style
        ):
            stripped = _TAG_RE.sub(" ", content).strip()
            if stripped:
                hidden.append(stripped)
    return hidden


def _try_decode_b64(blob: str) -> str | None:
    # try standard and urlsafe
    s = blob.strip().replace("-", "+").replace("_", "/")
    pad = (-len(s)) % 4
    s_padded = s + ("=" * pad)
    try:
        decoded = base64.b64decode(s_padded, validate=False)
    except Exception:
        return None
    # accept only if mostly printable text
    if not decoded:
        return None
    try:
        text = decoded.decode("utf-8")
    except Exception:
        try:
            text = decoded.decode("latin-1")
        except Exception:
            return None
    printable = sum(1 for c in text if c.isprintable() or c in "\n\r\t")
    if printable / max(1, len(text)) < 0.85:
        return None
    # avoid decoding random words; require some space/punctuation or common instruction words length
    if len(text.strip()) < 8:
        return None
    return text.strip()


def _suspicious_url_reason(url: str) -> str | None:
    try:
        parsed = urlparse(url)
    except Exception:
        return None
    qs = parse_qs(parsed.query)
    if not qs:
        return None
    for k, vals in qs.items():
        for v in vals:
            if len(v) >= 20:
                return f"suspicious query param '{k}' with long value"
            # base64-ish
            if re.fullmatch(r"[A-Za-z0-9+/_=-]{16,}", v or ""):
                return f"suspicious encoded query param '{k}'"
    # also suspicious if many params
    total = sum(len(v) for vals in qs.values() for v in vals)
    if total >= 40:
        return "long query string"
    return None


def normalize(text: str) -> NormalizedText:
    original = text or ""
    findings: List[dict] = []

    # unicode NFKC + homoglyph fold
    t = unicodedata.normalize("NFKC", original).translate(_HOMOGLYPH_TRANS)

    # zero width
    t2, had_zw = _strip_zero_width(t)
    if had_zw:
        findings.append({"rule": "hidden_zero_width", "evidence": "zero-width characters removed", "weight": 15})
    t = t2

    # hidden styled text
    hidden_texts = _extract_hidden_style_text(t)
    for ht in hidden_texts:
        findings.append({"rule": "hidden_invisible_text", "evidence": ht[:80], "weight": 25})

    # extract comments/scripts content but keep for scanning
    extra_parts: List[str] = []
    for m in _HTML_COMMENT_RE.finditer(t):
        content = m.group(1).strip()
        if content:
            findings.append({"rule": "hidden_html_comment", "evidence": content[:80], "weight": 20})
            extra_parts.append(content)
    for m in _SCRIPT_STYLE_RE.finditer(t):
        content = m.group(2).strip()
        if content:
            findings.append({"rule": "hidden_script_style", "evidence": content[:80], "weight": 10})
            extra_parts.append(content)

    # visible text (strip tags lightly) but keep original too
    visible = _TAG_RE.sub(" ", t)
    visible = re.sub(r"\s+", " ", visible).strip()

    # base64 blobs
    for m in _B64_RE.finditer(original):
        blob = m.group(1)
        decoded = _try_decode_b64(blob)
        if decoded:
            findings.append({"rule": "hidden_base64_payload", "evidence": decoded[:80], "weight": 25})
            extra_parts.append(decoded)

    # suspicious URLs
    urls = []
    urls += [m.group(1) for m in _MD_LINK_RE.finditer(original)]
    urls += [m.group(1) for m in _HTML_URL_RE.finditer(original)]
    seen = set()
    for url in urls:
        if url in seen:
            continue
        seen.add(url)
        reason = _suspicious_url_reason(url)
        if reason:
            findings.append({"rule": "suspicious_exfil_url", "evidence": f"{reason}: {url[:70]}", "weight": 20})

    parts = [visible] + extra_parts + hidden_texts
    clean = "\n".join(p for p in parts if p).strip() or visible
    deleet = clean.translate(_LEET_TRANS)
    if deleet != clean:
        clean = f"{clean}\n{deleet}"
    return NormalizedText(clean=clean, hidden_findings=findings)
