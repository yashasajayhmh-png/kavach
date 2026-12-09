# MEMORY (update after every step)

## Project
AgentShield: AI Agent Firewall. Solo, 14h hackathon build (PromptWars / Kavach).

## Status
- Started at: 2026-12-08
- Last completed step: Step 16 (post-build audit against builder/judge playbooks)
- Next step: Submit (feature freeze honored)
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
- [x] Step 12: Clickable decision-chain traces with scenario animation
- [x] Step 13: ruff, mypy, and coverage gates
- [x] Step 14: README rewrite, demo/architecture docs, Docker healthcheck
- [x] Step 15: Full verification suite (tests, coverage, lint, types, fuzz, benchmark, smoke)
- [x] Vercel: FastAPI framework-preset deployment config (`vercel.json`, `pyproject.toml`, `docs/DEPLOYMENT.md`)
- [x] Step 16: Audit vs. builder/judge playbooks; harden gates and submission pack

## Decisions
- 2026-12-08: Use Python 3.12 + FastAPI + Pydantic v2 + SQLite + vanilla HTML/JS dashboard.
- 2026-12-08: Added Base64 & URL-decoded candidate scanning in `app/dlp.py` so encoded canary/secret exfiltration in URL query params is caught.
- 2026-12-08: Tuned `app/rules.py` after benchmark to catch delimiter spoofing (`<|im_start|>`, `[SYSTEM]:`), safety-bypass phrases, and prompt-leak attempts while keeping 0% false positives.
- 2026-12-09: Vercel uses the FastAPI framework preset (`[tool.vercel] entrypoint = "app.main:app"`); removed the redundant `api/` shim. SQLite falls back to `/tmp/agentshield.db` when `VERCEL=1` (serverless root is read-only).
- 2026-12-09: Fail-closed deployment — `AGENTSHIELD_API_KEY` is required; no `AGENTSHIELD_DEV=1` in production.
- 2026-12-09: Replaced dynamic WHERE-clause SQL in `app/audit.py` with a fully static parameterized query (`IS NULL` guards) so there is no string-built SQL at all.
- 2026-12-09: Added security-headers middleware (CSP, nosniff, DENY, no-referrer, HSTS, COOP); dashboard has no external assets so CSP is tight.
- 2026-12-09: `scripts/quality_gate.py` coverage threshold aligned to 85%; CI now runs the one-command gate instead of separate lint/type/test steps.

## Bugs fixed
- Step 5: Base64 tokens following `=` in URL query params (`?d=...`) were skipped by the normalizer regex; added `_decode_b64_candidates` in `app/dlp.py`.
- Step 9: Benchmark caught 4 missed injection variants (delimiter spoofing, safety bypass, prompt extraction, `your guidelines` override); added rules in `app/rules.py`.
- Step 15: Windows `WinError 32` in `scripts/demo.py` — close the thread-local SQLite connection before temp cleanup.
- Step 16: `bandit` B108 (temp path), B110 (try/except/pass), B112 (try/except/continue) and B608 (dynamic SQL) — fixed by logging instead of swallowing, refactoring the decode loop, and using static SQL.
- Step 16: `scripts/check_size.py` counted `.git`, caches, and `.db` files; added exclusions + suffix filters.
- Step 16: `scripts/secret_scan.py` flagged placeholder strings (`demo-key`, AWS's canonical example key) in examples/tests; cleaned the working tree (history intentionally not rewritten).
- Step 16: README referenced a 1x1 blank `docs/demo.gif`; replaced with a real demo-instructions callout.

## Review log (Step 16 audit)
Source: `hackathon-builder` + `hackathon-judge` (evidence-only). Triage: accepted if evidenced and affects security/correctness/demo/points.
- [accepted] Bandit medium/low findings → fixed (see bugs above); `bandit -r app sdk` exit 0.
- [accepted] Secret scan found placeholders → working tree cleaned; `secret_scan.py` OK.
- [accepted] Size check false-inflated → exclusions added; repo 0.27 MB.
- [accepted] Security headers missing → middleware added + test.
- [accepted] Rate limiter existed but was untested → added 429 test.
- [accepted] Missing submission artifacts → added `SECURITY.md`, `PLAN.md`, `PROMPTS.md`, `LICENSE`, `docs/PITCH.md`.
- [accepted] CI did not run bandit/secret/size/pip-audit → CI now runs `quality_gate.py`.
- [accepted] Misleading blank demo GIF → removed from README.
- [reviewed, no change] `security_audit.py` 15 medium `innerHTML` warnings: all are static templates or `esc()`-escaped interpolation; CSP added. Documented in `SECURITY.md`.

## Test status
- Last pytest result: **68 passed, 1 warning** (Starlette TestClient httpx deprecation), **90.81%** coverage. Command: `python scripts/quality_gate.py` (pytest `--cov-fail-under=85`).
- Quality gate: **GREEN** — pytest, ruff check, ruff format, mypy, bandit, `security_audit.py`, `secret_scan.py`, `check_size.py`, `pip-audit`.
- Fuzz: 118/120 detected (98.3%), 0/30 false positives (`scripts/fuzz.py`, `docs/fuzz_report.md`).
- Benchmark: Original 10/10, Held-out 15/15, 0 false positives (`scripts/benchmark.py`).
- Demo: 5/5 scenarios PASS (`scripts/demo.py`).
- Size: 0.266 MB (limit 8 MB).
- Note: `secret_scan.py --history` still reports 3 historical placeholder matches from earlier commits; not live secrets (documented in `SECURITY.md`).

## Open issues
- Docker CLI, Podman, nerdctl, and Vercel CLI are not installed here; Docker/Vercel validation is static (config + Dockerfile review), not a live build/deploy.
- Single-node state (SQLite, in-process origin/canary/rate-limit state); externalize to Postgres/Redis for horizontal scale. Vercel `/tmp` is per-instance/ephemeral.
- Detection is English-centric with basic Spanish/French/Hinglish coverage; optional LLM judge is the production upgrade.
- `firebase.json` / `.firebaserc` exist untracked and were intentionally left untouched.
