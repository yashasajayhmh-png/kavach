#!/usr/bin/env python3
"""Run all AgentShield demo scenarios end-to-end."""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.audit import close_thread_connection  # noqa: E402
from app.firewall import Firewall  # noqa: E402
from app.scenarios import SCENARIOS, run_scenario  # noqa: E402


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["AGENTSHIELD_DB"] = str(Path(tmp) / "demo.db")
        try:
            fw = Firewall(policy_path=ROOT / "policy.yaml")
            all_ok = True
            for spec in SCENARIOS:
                fw.reset()
                res = run_scenario(spec.id, fw)
                sc = res["scenario"]
                dec = res["decision"]
                status = "PASS" if sc["passed"] else "FAIL"
                if not sc["passed"]:
                    all_ok = False
                print(f"[{status}] {sc['title']} -> outcome={dec['outcome']} risk={dec['risk']} ({dec['reasons'][0]})")
            return 0 if all_ok else 1
        finally:
            # Windows cannot delete an open SQLite file; close before temp cleanup.
            close_thread_connection()


if __name__ == "__main__":
    raise SystemExit(main())
