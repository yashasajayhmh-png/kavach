from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, Optional

from .models import ContentItem, ScanResult, Source, TrustLevel


DEFAULT_TRUST = {
    Source.user: TrustLevel.trusted,
    Source.system: TrustLevel.trusted,
    Source.email: TrustLevel.untrusted,
    Source.web: TrustLevel.untrusted,
    Source.document: TrustLevel.untrusted,
    Source.tool_output: TrustLevel.untrusted,
}


@dataclass
class TaintRecord:
    item: ContentItem
    trust: TrustLevel
    scan_verdict: Optional[str] = None
    reason: str = ""


class TaintTracker:
    def __init__(self) -> None:
        self._items: Dict[str, TaintRecord] = {}

    def register(self, item: ContentItem, scan_result: ScanResult | None = None) -> TaintRecord:
        trust = DEFAULT_TRUST.get(item.source, TrustLevel.untrusted)
        reason = f"default:{item.source.value}->{trust.value}"
        verdict = None
        if scan_result is not None:
            verdict = scan_result.verdict
            if scan_result.verdict == "malicious":
                trust = TrustLevel.untrusted
                reason = "malicious_scan_forces_untrusted"
            elif item.trust == TrustLevel.untrusted:
                # preserve explicit untrusted
                trust = TrustLevel.untrusted
        # if the item itself declares untrusted, honor it
        if item.trust == TrustLevel.untrusted:
            trust = TrustLevel.untrusted
            if reason.startswith("default") and DEFAULT_TRUST.get(item.source) == TrustLevel.trusted:
                reason = "item_marked_untrusted"
        rec = TaintRecord(item=item, trust=trust, scan_verdict=verdict, reason=reason)
        self._items[item.id] = rec
        return rec

    def get(self, item_id: str) -> Optional[TaintRecord]:
        return self._items.get(item_id)

    def is_tainted(self, origin_ids: Iterable[str]) -> bool:
        for oid in origin_ids:
            rec = self._items.get(oid)
            if rec is None:
                # unknown origin is treated as tainted for safety
                return True
            if rec.trust == TrustLevel.untrusted:
                return True
        return False

    def trust_for(self, origin_ids: Iterable[str]) -> TrustLevel:
        return TrustLevel.untrusted if self.is_tainted(origin_ids) else TrustLevel.trusted

    def clear(self) -> None:
        self._items.clear()
