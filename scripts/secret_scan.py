#!/usr/bin/env python3
"""Scan for hardcoded secrets. Use --history to also scan git history.

Never commit real keys: use .env (git-ignored) + .env.example instead.
"""
from __future__ import annotations

import argparse
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PATTERNS = [
    ("AWS access key", r"AKIA[0-9A-Z]{16}"),
    ("GitHub token", r"gh[pousr]_[A-Za-z0-9]{36,255}"),
    ("Slack token", r"xox[baprs]-[A-Za-z0-9-]+"),
    ("Stripe key", r"(sk|pk)_(live|test)_[A-Za-z0-9]{24,}"),
    ("JWT", r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    ("generic secret assignment",
     r"""(?i)\b(?:api[_-]?key|secret[_-]?key|password|passwd|secret|token|private[_-]?key)\b\s*[:=]\s*["'][^"']{3,}["']"""),
    ("basic auth in URL", r"https?://[^:]+:[^@]+@"),
]

EXCLUDE_DIRS = {".venv", "__pycache__", ".pytest_cache", ".ruff_cache",
                ".mypy_cache", "node_modules", ".git"}


def scan_files() -> list[tuple[str, str, int]]:
    findings = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if set(path.parts) & EXCLUDE_DIRS:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            for label, pat in PATTERNS:
                if re.search(pat, line):
                    findings.append((label, str(path.relative_to(ROOT)), i))
    return findings


def scan_history() -> list[tuple[str, str, int]]:
    try:
        proc = subprocess.run(["git", "log", "-p", "--all"], cwd=ROOT,
                              capture_output=True, text=True)
    except FileNotFoundError:
        print("secret_scan: git not available; skipping --history")
        return []
    findings = []
    cur_file = None
    for i, line in enumerate(proc.stdout.splitlines(), 1):
        m = re.match(r'^(?:diff --git a/|diff --git "a/)(.+?)(?: b/|")', line)
        if m:
            cur_file = m.group(1)
        for label, pat in PATTERNS:
            if re.search(pat, line):
                findings.append((label, cur_file or "?", i))
    return findings


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--history", action="store_true",
                    help="scan git history too (run before pushing)")
    args = ap.parse_args()

    findings = scan_files()
    if args.history:
        findings += scan_history()

    if findings:
        print(f"secret_scan: {len(findings)} possible secret(s)")
        for label, file, line in findings:
            print(f"  [{label}] {file}:{line}")
        print("FAIL: possible secrets detected (use .env + .env.example, never hardcode)")
        return 1
    print("secret_scan: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
