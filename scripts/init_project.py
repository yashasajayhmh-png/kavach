#!/usr/bin/env python3
"""Scaffold a hackathon project: MEMORY.md, review subagents, references.

Usage: python scripts/init_project.py <dir>

Copies assets/MEMORY_TEMPLATE.md -> <dir>/MEMORY.md (if absent),
assets/agents/* -> <dir>/.claude/agents/, and ensures <dir>/references/ exists.
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve()
ROOT = SCRIPT.parents[1]            # repo root (parent of scripts/)
ASSETS = ROOT / "assets"
AGENTS_SRC = ASSETS / "agents"
MEMORY_TEMPLATE = ASSETS / "MEMORY_TEMPLATE.md"


def copy_file(src: Path, dst: Path) -> bool:
    if not src.exists():
        print(f"SKIP (source missing): {src}")
        return False
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    print(f"wrote {dst}")
    return True


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: python scripts/init_project.py <dir>")
        return 2
    target = Path(sys.argv[1]).resolve()
    target.mkdir(parents=True, exist_ok=True)

    ok = True

    # 1. MEMORY.md (never overwrite an existing one)
    memory_dst = target / "MEMORY.md"
    if memory_dst.exists():
        print(f"exists (kept): {memory_dst}")
    else:
        ok &= copy_file(MEMORY_TEMPLATE, memory_dst)

    # 2. review subagents -> .claude/agents/
    agents_dst = target / ".claude" / "agents"
    if AGENTS_SRC.exists():
        for agent in sorted(AGENTS_SRC.iterdir()):
            if agent.is_file():
                ok &= copy_file(agent, agents_dst / agent.name)
    else:
        print(f"SKIP (source missing): {AGENTS_SRC}")

    # 3. references skeleton
    refs_dst = target / "references"
    refs_dst.mkdir(parents=True, exist_ok=True)
    print(f"ensured dir: {refs_dst}")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
