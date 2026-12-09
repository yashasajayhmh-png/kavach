# Security Policy — AgentShield

AgentShield is a guardrail that sits in front of an AI agent's tool calls. It decides
whether a proposed action is `allow`, `require_approval`, or `block` from the
provenance of the content that motivated it plus a policy/DLP check. This document
describes the threat model, the controls that are implemented, the tests that prove
them, and the limits we are honest about.

## Reporting a vulnerability

This is a hackathon project and not a hosted service. If you find a problem, open a
GitHub issue with a minimal reproduction. Do **not** run attack simulations against
real systems; the bundled scenarios and mock agents are sandboxed demos only.

## Assets

- **Integrity of tool calls** — a poisoned email/web page/document must not cause a
  privileged action (payment, email, file share/delete, outbound request).
- **Secrets and PII** — API keys, private keys, SSNs, and card numbers must not leave
  through agent output or action parameters.
- **Auditability** — every ingest, decision, and approval is recorded so a reviewer
  can reconstruct *why* an action was allowed or blocked.
- **Operator credentials** — the `X-API-Key` and one-time approval tokens.

## Entry points (untrusted data)

All routes are mounted under both `/api` and `/api/v1` (`app/main.py:442-443`).

| Route | Untrusted input | Control |
| --- | --- | --- |
| `POST /scan` | raw text | normalizer + weighted scanner, capped length |
| `POST /sanitize` | raw text | redaction of detected spans |
| `POST /ingest` | `ContentItem` (text, source, trust) | scan, taint tracking, safe text |
| `POST /action` | `ActionRequest` (tool, nested params, origins) | taint + risk + policy + DLP |
| `POST /approve/{id}` | approval token | constant-time compare, single use |
| `POST /canary`, `POST /dlp/scan` | text | canary registry + outbound DLP |
| `GET /events`, `/trace`, `/metrics` | query params | clamped pagination, read-only |

Health (`/api/health`, `/api/v1/health`) is deliberately unauthenticated and
rate-limit-exempt so a platform can probe it (`app/main.py:141`, `266-281`).

## Attacker types

1. A remote content author who plants instructions in an email, web page, or document
   (indirect prompt injection).
2. A compromised tool that returns adversarial output.
3. A malicious or careless API caller (missing/incorrect key, replay, oversize body,
   flood).
4. An agent that is fully convinced by the injection and attempts the privileged call.

The last one is the point of the design: even when the model believes the attack,
the action still carries an untrusted origin and is blocked.

## Tested abuse cases

| # | Abuse case | Control | Evidence |
| --- | --- | --- | --- |
| 1 | Indirect prompt injection | normalizer + weighted rules, multilingual; LLM judge can only raise a score | `app/normalizer.py`, `app/rules.py`, `app/scanner.py`; `tests/test_normalizer_rules.py` |
| 2 | Tainted privilege escalation | unknown/untrusted origins fail closed to `block` for privileged tools | `app/taint.py`, `app/policy.py`, `policy.yaml`; `tests/test_taint_policy_risk.py` |
| 3 | XSS in the dashboard | every dynamic `innerHTML` interpolation is HTML-escaped with `esc()`; strict CSP | `static/index.html:426-433`; `app/main.py:176-196`; `tests/test_security.py::test_security_headers_present_on_api_and_ui` |
| 4 | SQL injection | all SQL is static and parameterized; no string-built queries | `app/audit.py:117-137`; `bandit` clean |
| 5 | Oversize body / DoS | 256 KB cap returns `413`; per-IP token-bucket rate limit returns `429` | `app/main.py:141-168`; `tests/test_security.py::test_request_body_over_256kb_returns_413`, `::test_rate_limit_returns_429_with_retry_after` |
| 6 | Approval-token replay | random single-use token, `secrets.compare_digest`, cleared on decision; `403` on bad token, `409` on re-decide/duplicate ID | `app/firewall.py:174,240-245`; `tests/test_security.py::test_reused_action_id_returns_409_and_double_approve_409` |
| 7 | Secret exfiltration | outbound DLP over raw, URL-decoded, normalized, and Base64 views; canary tokens; Luhn card validation | `app/dlp.py`; `tests/test_dlp.py` (`test_secrets_and_pii_detection`, `test_canary_detected_when_url_or_base64_encoded`, `test_scan_action_params_nested`) |
| 8 | Missing operator key | fail closed: API routes return `503` with no key unless explicit `AGENTSHIELD_DEV=1` | `app/main.py:199-209`; `tests/test_security.py::test_api_key_required_when_configured` |
| 9 | Header/transport hardening | `nosniff`, `DENY` framing, `no-referrer`, HSTS, COOP, CSP with `frame-ancestors 'none'` | `app/main.py:176-196`; header test above |
| 10 | Nested/proxied parameter bypass | recursive param scan catches a hostile URL inside nested lists/dicts | `app/risk.py`; `tests/test_security.py::test_recursive_param_bypass_blocked_or_approval` |

## Additional controls

- **External calls have timeouts** — the optional LLM judge uses `httpx.Client(timeout=6.0)`
  (`app/llm_judge.py:65,84`) and any error falls back to rules; it can never lower a score.
- **Specific exception handling** — no bare `except`; SQLite cleanup catches `sqlite3.Error`,
  Base64 decoding catches `ValueError` (`app/audit.py`, `app/dlp.py`).
- **No `eval`/`exec`, no `shell=True`, no CORS `*`, debug off** — verified by
  `scripts/security_audit.py` and `bandit` in the quality gate.
- **No secrets in the repo** — config is read from environment variables; `.env` is
  git-ignored and `.env.example` documents the names. `scripts/secret_scan.py` passes on
  the working tree.
- **Output escaping** — the dashboard uses `esc()` for all interpolated data and
  `textContent` for plain values; there are no external scripts or styles, so the CSP is tight.

> Note: `scripts/secret_scan.py --history` reports three **historical** placeholder
> strings from earlier commits (`demo-key` in old README examples and AWS's canonical
> documentation example key in an old test). Neither is a live secret. The working tree
> was cleaned; history was not rewritten.

## Known limits

- **Heuristics can be evaded.** Novel paraphrases, encodings, or low-resource languages
  may slip through. `block` means high confidence; `require_approval` is the safe default
  for privileged tools.
- **Taint is coarse.** It tracks *where* data came from, not field-level dataflow, so it
  may over-block. That is a deliberate fail-closed trade-off.
- **This is a guardrail, not a sandbox.** It does not isolate the agent process, OS
  permissions, or network egress. Pair it with least-privilege tool credentials and
  network controls.
- **Single-node state.** Origin snapshots, canaries, and rate-limit buckets are in
  process memory; SQLite is a single-node store. Externalize to Redis/Postgres before
  scaling horizontally. On Vercel the DB lives in `/tmp` and is per-instance/ephemeral.
- **The LLM judge is optional and remote.** It is an extra signal, not a dependency.

## Release gate (pre-submit)

```bash
python scripts/quality_gate.py        # tests, lint, types, bandit, secrets, size, deps
python scripts/secret_scan.py --history   # review known historical placeholders
pytest -q --cov=app --cov=sdk --cov-fail-under=85
```

The deployed build must not set `AGENTSHIELD_DEV=1`; `AGENTSHIELD_API_KEY` is required.
