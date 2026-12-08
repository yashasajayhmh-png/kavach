# MEMORY (update after every step)

## Project
AgentShield: AI Agent Firewall. Solo, 14h hackathon build.

## Status
- Started at: 2026-12-08
- Last completed step: Step 11 (Final QA and buffer)
- Next step: Complete
- In progress: none

## Checklist
- [x] Step 0: Setup and guardrails
- [x] Step 1: Core models, audit log, API skeleton
- [x] Step 2: Normalizer and rule-based injection scanner
- [x] Step 3: Optional LLM judge
- [x] Step 4: Taint tracking, policy engine, risk scoring
- [x] Step 5: Outbound leak guard and canary tokens (`app/dlp.py`, `tests/test_dlp.py`)
- [x] Step 6: Firewall pipeline and full API (`app/firewall.py`, `app/main.py`, `tests/test_firewall_api.py`)
- [x] Step 7: Mock agents and attack scenarios (`app/scenarios.py`, `tests/test_scenarios.py`)
- [x] Step 8: Dashboard (`static/index.html` served at `/`)
- [x] Step 9: Benchmark (`scripts/benchmark.py`) and rule tuning (`app/rules.py`)
- [x] Step 10: README, demo script, size check (`README.md`, `scripts/demo.py`, `scripts/check_size.py`)
- [x] Step 11: Final QA and buffer

## Decisions
- 2026-12-08: Use Python 3.12 + FastAPI + Pydantic v2 + SQLite + vanilla HTML/JS dashboard.
- 2026-12-08: Added Base64 & URL-decoded candidate scanning in `app/dlp.py` so encoded canary/secret exfiltration in URL query params is caught.
- 2026-12-08: Tuned `app/rules.py` after benchmark to catch delimiter spoofing (`<|im_start|>`, `[SYSTEM]:`), safety-bypass phrases, and prompt-leak attempts while keeping 0% false positives.

## Bugs fixed
- Step 5: Base64 tokens following `=` in URL query params (`?d=...`) were skipped by the normalizer regex; added `_decode_b64_candidates` in `app/dlp.py`.
- Step 9: Benchmark caught 4 missed injection variants (delimiter spoofing, safety bypass, prompt extraction, `your guidelines` override); added rules in `app/rules.py`.

## Open issues
- Git is not installed/available in this environment.

## Test status
- Last pytest result: 34 passed, 1 warning (Starlette TestClient httpx deprecation). Command: `.\.venv\Scripts\python.exe -m pytest -q`
- Last size check: 0.100 MB OK (`.\.venv\Scripts\python.exe scripts\check_size.py`)
- Benchmark: 10/10 attacks detected (100.0%), 0/10 false positives (0.0%), 0.37 ms/sample (`.\.venv\Scripts\python.exe scripts\benchmark.py`)
- Demo: 5/5 scenarios PASS (`.\.venv\Scripts\python.exe scripts\demo.py`)
