#!/usr/bin/env python3
"""Check repo size (excluding .venv). Exits 1 if over 8 MB."""
from __future__ import annotations
import os
import sys
from pathlib import Path

EXCLUDE_DIRS = {".venv", "__pycache__", ".pytest_cache", "node_modules"}
LIMIT_MB = 8.0


def total_bytes(root: Path) -> int:
    total = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS]
        for name in filenames:
            p = Path(dirpath) / name
            try:
                total += p.stat().st_size
            except OSError:
                pass
    return total


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    size = total_bytes(root)
    mb = size / (1024 * 1024)
    print(f"Repo size (excl .venv): {mb:.3f} MB ({size} bytes)")
    if mb > LIMIT_MB:
        print(f"FAIL: over {LIMIT_MB} MB limit")
        return 1
    print("OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
