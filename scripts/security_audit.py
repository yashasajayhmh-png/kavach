#!/usr/bin/env python3
"""Static security audit: flags dangerous code patterns.

Checks: string-built SQL (SQLi), shell=True, eval/exec, XSS sinks
(innerHTML / document.write), CORS '*', debug=True, weak hashes (md5/sha1),
HTTP calls without an explicit timeout.

Application code is scanned; the audit tooling scripts themselves are
skipped so their pattern definitions do not self-flag.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SELF = Path(__file__).resolve()

# files the scanner should never inspect (tooling, vendored, caches)
EXCLUDE_NAMES = {"security_audit.py", "secret_scan.py"}
EXCLUDE_DIRS = {".venv", "__pycache__", ".pytest_cache", ".ruff_cache",
                ".mypy_cache", "node_modules", ".git"}

SQL_KEYWORDS = r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER)\b"
# interpolation markers that turn a SQL string into a real injection risk
INTERP = r"""(?xi)(?:f|rf|fr|u|ur|ru)["']|\.format\(|%\s*\(|["']\s*\+\s*["']|\+\s*["']"""

# (id, severity, regex, message, allowed extensions)
CHECKS = [
    ("SHELL_TRUE", "high", r"shell\s*=\s*True", "shell=True (command injection risk)", {".py"}),
    ("EVAL_EXEC", "high", r"\b(?:eval|exec)\s*\(", "eval/exec call (code injection risk)", {".py"}),
    ("XSS_INNERHTML", "medium", r"innerHTML\s*=", "innerHTML assignment (XSS risk)",
     {".html", ".js", ".jsx", ".ts", ".tsx"}),
    ("XSS_DOC_WRITE", "medium", r"document\.write\s*\(", "document.write (XSS risk)",
     {".html", ".js"}),
    ("CORS_STAR", "medium", r"""(?i)allow_origins\s*=\s*\[[^\]]*\*""",
     "CORS allows all origins", {".py", ".js", ".ts"}),
    ("DEBUG_TRUE", "medium", r"debug\s*=\s*True", "debug=True in production-like code", {".py"}),
    ("WEAK_HASH", "medium", r"\b(?:hashlib\.)?(?:md5|sha1)\s*\(", "weak hash (md5/sha1)", {".py"}),
    ("MISSING_TIMEOUT", "low",
     r"\b(?:httpx|requests|urllib\.request)\.(?:get|post|put|patch|delete|request|urlopen)\s*\(",
     "HTTP call without explicit timeout", {".py"}),
]

_EXT_SET = {".py", ".html", ".js", ".jsx", ".ts", ".tsx"}


def _has_interp(line: str) -> bool:
    return bool(re.search(INTERP, line))


def scan() -> list[tuple[str, str, int, str, str]]:
    findings = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if set(path.parts) & EXCLUDE_DIRS:
            continue
        if path.resolve() == SELF or path.name in EXCLUDE_NAMES:
            continue
        ext = path.suffix.lower()
        if ext not in _EXT_SET:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        lines = text.splitlines()
        for i, line in enumerate(lines, 1):
            # --- SQLi: only when string interpolation is actually used ---
            if re.search(r"\b(?:execute|executemany)\s*\(", line) and \
               re.search(SQL_KEYWORDS, line) and _has_interp(line):
                findings.append(("SQLI", "high", i,
                                 str(path.relative_to(ROOT)),
                                 "string-built SQL (injection risk)"))
            # --- every other pattern ---
            for check_id, severity, pattern, msg, allowed in CHECKS:
                if ext not in allowed:
                    continue
                if re.search(pattern, line):
                    findings.append((check_id, severity, i,
                                     str(path.relative_to(ROOT)), msg))
    return findings


def main() -> int:
    findings = scan()
    high = [f for f in findings if f[1] == "high"]
    if not findings:
        print("security_audit: OK (no dangerous patterns found)")
        return 0
    print(f"security_audit: {len(findings)} finding(s) ({len(high)} high)")
    for check_id, severity, line, file, msg in findings:
        print(f"  [{severity}] {check_id}: {file}:{line} — {msg}")
    if high:
        print("FAIL: high-severity findings present")
        return 1
    print("WARN: medium/low findings only (review before commit)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
