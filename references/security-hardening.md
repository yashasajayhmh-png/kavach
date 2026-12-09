# Security Hardening — baseline controls (apply from the first route, never retrofit)

## Threat model (15 min, mandatory — write into PLAN.md section "Security")
1. **Assets** — what is being protected (user data, agent actions, secrets, integrity of tool calls).
2. **Entry points** — every route/file upload/LLM input that accepts untrusted data.
3. **Attacker types** — malicious end user, compromised third-party content, prompt-injection payload, insider.
4. **Top 5 abuse cases** — each with a control and a test (template below).

| # | Abuse case | Control | Test |
|---|------------|---------|------|
| 1 | Prompt injection / instruction override | normalizer + weighted scanner; LLM judge never lowers score | inject blocked |
| 2 | XSS | escape output (`textContent`); never innerHTML with untrusted text | XSS inert |
| 3 | SQL injection | parameterized queries only; no string-built SQL | injection blocked |
| 4 | Oversize body / DoS | max request size; 413 on oversize | 4xx returned |
| 5 | Secret exfiltration | outbound DLP + canary tokens; no secrets in code | canary detected |
| 6 | Cross-agent privilege escalation | scoped per-caller API keys (PBKDF2 hash + lookup digest); record caller id | wrong scope → 403; revoked → 401 |
| 7 | Repudiation / log tampering | SHA-256 hash-chained audit + `/audit/verify` (`{valid, first_bad_id, checked}`) | mutate a row → verify flags it |
| 8 | LLM dependency outage / hang | hard timeout + circuit breaker → deterministic fallback; judge is raise-only | timeout/failure → fallback, no hang |
| 9 | Obfuscated or non-English payload | multilingual/unicode fuzz mutators; keep benign false positives at zero | per-mutator detection + 0 FP |

Abuse cases that are demo-able (injection blocked, XSS inert, rate limit hit, audit chain broken) become part of the pitch.

## Rules of thumb
- **Untrusted input (users, files, LLM output) is data, never code, markup, SQL, or shell.**
- No `eval`/`exec`, no `shell=True`, no string-built SQL (parameterized queries only), no `innerHTML` with untrusted text.
- Validate schemas and sizes; return `4xx`, never `500`, for bad input.
- Timeouts on every external/HTTP call (including LLM judges) and a breaker to shed load.
- **Persist security state** (taint, provenance, canaries, issued keys) to a store that survives restart; rehydrate on startup.
- **Never store raw keys.** Store a slow hash (PBKDF2/argon2) plus a non-secret lookup digest; return the key once at creation.
- Escape in the UI (`textContent`, or a single `esc()` string builder); validate on the boundary.
- No real secrets or PII in the repo: `.env` (git-ignored) + `.env.example`; fake data only.
- Run attack simulations only in a sandbox with mock bank/mailbox — never against real systems.

## Security tests (one per abuse case)
- injection, XSS, oversize body, IDOR, rate limit, missing secret, prompt injection.
- scoped key: wrong scope → 403, revoked → 401, duplicate id → 409; legacy admin key still works.
- audit chain: valid passes; tampering a row makes `/audit/verify` report the first bad id.
- LLM judge: simulated timeout and repeated failure → deterministic fallback, no hang; judge never lowers a block.
- persistence: write state, start a fresh process, assert it rehydrated.
- Fuzz parsers with random and hostile strings, including non-English/unicode mutators; timing tests for regex/parsing (no slow paths on 200 KB input). Keep benign false positives at zero.

## Security release gate (pre-submit)
- `quality_gate.py` GREEN
- `secret_scan.py --history` clean
- External benchmark run offline and reported honestly (OOD recall + false positives + p95, labelled as OOD)
- Deployed build has debug/demo shortcuts OFF
