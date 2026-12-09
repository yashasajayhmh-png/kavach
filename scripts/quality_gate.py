#!/usr/bin/env python3
r"""One-command quality gate: tests, lint, types, SAST, deps, secrets, size.

Exits 0 only when every enabled check is GREEN. A missing tool is reported
with an install hint and counts as a failure (do not ignore it).

Tools are resolved against the running Python's directory (the venv
Scripts/bin folder) first, then PATH — so the gate works whether the venv
is activated or invoked directly via ``.\.venv\Scripts\python.exe``.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable
PY_DIR = Path(PY).parent
EXE_SUFFIX = ".exe" if os.name == "nt" else ""

RESULTS: list[tuple[str, int]] = []  # (name, returncode)


def resolve_tool(tool: str) -> str | None:
    """Locate an executable: PATH first, then next to the running Python."""
    found = shutil.which(tool)
    if found:
        return found
    candidate = PY_DIR / (tool + EXE_SUFFIX)
    if candidate.exists():
        return str(candidate)
    return None


def run(name: str, cmd: list[str]) -> int:
    print(f"\n=== {name} ===")
    executable = resolve_tool(cmd[0])
    if executable is None:
        print(f"TOOL MISSING: {' '.join(cmd)}")
        print("install hint: pip install " + _hint(cmd[0]))
        RESULTS.append((name, 1))
        return 1
    full_cmd = [executable] + cmd[1:]
    try:
        proc = subprocess.run(full_cmd, cwd=ROOT, capture_output=True, text=True)
    except FileNotFoundError:
        print(f"TOOL MISSING: {' '.join(cmd)}")
        print("install hint: pip install " + _hint(cmd[0]))
        RESULTS.append((name, 1))
        return 1
    out = (proc.stdout or "") + (proc.stderr or "")
    print(out, end="")
    if out and not out.endswith("\n"):
        print()
    RESULTS.append((name, proc.returncode))
    return proc.returncode


def _hint(tool: str) -> str:
    hints = {
        "ruff": "ruff",
        "bandit": "bandit",
        "pytest": "pytest pytest-cov",
        "mypy": "mypy",
        "pip-audit": "pip-audit",
    }
    return hints.get(tool, tool)


def have(tool: str) -> bool:
    return resolve_tool(tool) is not None


def main() -> int:
    failures = 0

    # 1. tests (with coverage on core code)
    failures += run("pytest", [PY, "-m", "pytest", "-q",
                               "--cov=app", "--cov=sdk", "--cov-fail-under=85"])

    # 2. lint + types
    if have("ruff"):
        failures += run("ruff check", ["ruff", "check", "app", "sdk",
                                       "tests", "scripts", "examples"])
        failures += run("ruff format --check", ["ruff", "format", "--check",
                                                "app", "sdk"])
    else:
        print("\n=== ruff ===\nTOOL MISSING: ruff\ninstall: pip install ruff\n")
        failures += 1

    if have("mypy"):
        failures += run("mypy", ["mypy", "app", "sdk"])
    else:
        print("\n=== mypy ===\nTOOL MISSING: mypy\ninstall: pip install mypy\n")
        failures += 1

    # 3. SAST
    if have("bandit"):
        failures += run("bandit", ["bandit", "-q", "-r", "app", "sdk"])
    else:
        print("\n=== bandit ===\nTOOL MISSING: bandit\ninstall: pip install bandit\n")
        failures += 1

    # 4. repo scripts
    failures += run("security_audit.py", [PY, "scripts/security_audit.py"])
    failures += run("secret_scan.py", [PY, "scripts/secret_scan.py"])
    failures += run("check_size.py", [PY, "scripts/check_size.py"])

    # 5. dependency audit
    if have("pip-audit"):
        failures += run("pip-audit", ["pip-audit"])
    else:
        print("\n=== pip-audit ===\nTOOL MISSING: pip-audit\ninstall: pip install pip-audit\n")
        failures += 1

    # summary
    print("\n" + "=" * 60)
    print("QUALITY GATE SUMMARY")
    for name, rc in RESULTS:
        print(f"  [{'GREEN' if rc == 0 else 'RED'}] {name}")
    print("=" * 60)
    if failures:
        print(f"FAIL: {failures} check(s) not green. Fix before committing.")
        return 1
    print("GATE GREEN")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
