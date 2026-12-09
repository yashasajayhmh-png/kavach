# Code Quality — clean-code standards

## Structure
- **Thin routes**: HTTP in/out only (parse request, call core, return response). No business logic in route handlers.
- **Pure testable core**: the hard/differentiating logic lives in plain functions/classes with no framework dependencies, easy to unit test.
- **Typed and validated boundaries**: Pydantic models at every boundary; validate input size/schema before touching core.
- **Specific error handling**: no bare `except`; catch specific exceptions; return 4xx for client errors, 500 only for genuine server errors.
- **No dead code**: remove unused imports, functions, and files.
- **Additive API evolution**: keep existing routes/shapes and add optional fields rather than renaming/removing (e.g. add `approval_token` without touching `action`/`decision`). Keep `/api` and versioned `/api/v1` aliases in sync.
- **Single escaped output sink (frontend)**: route all dynamic markup through one `mount(el, html)` helper with an `esc()` pass on every value, so XSS review has one `innerHTML =` line to audit instead of many. Prefer event delegation over inline handlers.

## Verification at every step
- Lint clean: `ruff check` and `ruff format --check`.
- Types clean: `mypy app sdk`.
- Tests written with the code; full suite green; never leave the suite red.
- Coverage 80% on core logic; do not chase 100%.
- `python scripts/quality_gate.py` GREEN to commit.
- One test isolation rule: temp DB per test, reset global state in fixtures (rate limiter, caches, breaker, temp DB).
- **Re-runnable deterministic scenarios**: demos and fixtures must produce the same outcome on repeat runs; use per-run unique ids so replay/duplicate guards never fire on a second run. Test it (run the same scenario twice).
- **Additive contract tests**: assert new optional response fields appear where expected and are absent/`None` where not; keep backwards-compatible endpoints under test.
- **External benchmark**: vendor a small labelled corpus under `data/`, run offline, and report in-distribution vs out-of-distribution separately (recall, false positives, p95). Label OOD numbers as OOD.

## Per-step step template (PLAN.md)
```
STEP N: <name> (time-box)
Goal:
Tasks:
Verify: (exact commands, tests, manual checks)
Done when:
Memory update: (what to record)
Security: (inputs touched and control applied)
```

## Common bug list
See `references/common-bugs.md`.
