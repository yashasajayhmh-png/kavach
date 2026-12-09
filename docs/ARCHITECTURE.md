# AgentShield Architecture

AgentShield sits between an AI agent and its tools. Untrusted content is ingested, normalized, scanned, and taint-tracked; every proposed tool call is then scored and checked against policy before it can execute.

## Request flow

```mermaid
sequenceDiagram
    participant Agent
    participant API as FastAPI (/api/v1)
    participant N as Normalizer
    participant S as Scanner (rules + optional judge)
    participant T as Taint tracker
    participant P as Risk + Policy + DLP
    participant A as SQLite audit

    Agent->>API: POST /ingest (email/web/doc/tool output)
    API->>N: normalize (NFKC, zero-width, HTML, Base64, URLs)
    N->>S: normalized views
    S-->>API: score, verdict, findings
    API->>T: register(item, scan result)
    API->>A: log "ingest" + origin snapshot
    API-->>Agent: trust, tainted, scan, safe_text

    Agent->>API: POST /action (tool + params + origin_ids)
    API->>P: score_action + taint check
    P->>P: scan params for secrets/canaries
    P-->>API: allow / require_approval / block
    API->>A: log "action_check" + origin chain + rules
    API-->>Agent: decision (+ one-time approval_token)
```

The dashboard reads the same audit data (`/metrics`, `/events`, `/trace/{action_id}`, `/approvals`) to show live counts, recent events, and an inline decision chain.

## Components

| Layer | Files | Responsibility |
| --- | --- | --- |
| HTTP / auth | `app/main.py`, `app/auth.py` | Routes, `/api` + `/api/v1` aliases, fail-closed API-key auth, scoped per-agent keys (PBKDF2), request IDs, rate limit, 256 KB body limit, error envelope |
| Normalizer | `app/normalizer.py` | NFKC, homoglyph and leet folding, zero-width removal, hidden comment/CSS extraction, Base64 decode, suspicious URL detection |
| Scanner | `app/rules.py`, `app/scanner.py` | Weighted rules (English, Spanish, French, German, Hinglish), optional LLM judge, capped 0–100 score, deduped findings |
| LLM judge | `app/llm_judge.py` | Optional Anthropic/Gemini classifier; hard 2 s timeout, circuit breaker (3 failures / 30 s), structured fallback logs; can only raise a rule score |
| Taint | `app/taint.py` | Trusted/untrusted provenance per item; unknown origins are treated as tainted; write-through to SQLite |
| Risk | `app/risk.py` | Per-tool base risk, payment limits, recursive domain checks, taint bump, task mismatch |
| Policy | `app/policy.py`, `policy.yaml` | Validated YAML policy; maps risk + taint to `allow` / `require_approval` / `block` |
| DLP | `app/dlp.py` | Persisted canary registry, secret/PII regexes, Luhn card validation, multi-view decoding |
| Firewall | `app/firewall.py` | Orchestrates ingest/action/approval; persists approvals, origin snapshots, and duplicate action IDs; tags events with `agent_id` |
| Audit | `app/audit.py` | SQLite WAL store with thread-local connections; hash-chained events, approvals, action IDs, origins, canaries, agents |
| Scenarios | `app/scenarios.py` | Five built-in attack/benign demos used by the dashboard |
| SDK | `sdk/agentshield_client.py` | Sync client, `guard` decorator, typed errors (`BlockedError`, `ApprovalRequired`) |
| Dashboard | `static/index.html` | Vanilla JS UI: metrics, scenarios, scanner, approvals, events, SVG traces; light/dark; 375 px safe |

## Trust and taint model

Each `ContentItem` has a declared trust level plus a source-derived default:

| Source | Default |
| --- | --- |
| `user`, `system` | trusted |
| `email`, `web`, `document`, `tool_output` | untrusted |

A malicious scan forces untrusted. An action is tainted if any `origin_id` is untrusted **or unknown** — a fail-closed choice. Tainted origins trigger `block` for privileged tools (`send_payment`, `send_email`, `share_file`, `delete_file`, `web_request` per `policy.yaml`).

Taint is intentionally coarse: it tracks *where data came from*, not field-level dataflow. This keeps the guard fast and auditable at the cost of some over-blocking.

## Decisions and risk

`Risk & Policy` evaluates every string in `params` recursively, including nested dicts/lists, and extracts domains from URLs and email addresses. Base risks: `send_payment` 60, `delete_file` 55, `share_file` 45, `send_email` 40, `web_request` 25, `read_file` 10. External domains, blocked domains, payment limits, taint, and task mismatch add risk.

Outcomes:

- **block** — tainted privileged action, DLP/canary leak, or risk ≥ 80.
- **require_approval** — always-approval tools, risk 40–79, or non-tainted privileged tools by default.
- **allow** — everything else.

The response includes the rules that fired, e.g. `taint_privileged_block`, `dlp_canary_leak`, `risk_approval_band`.

## Approval token lifecycle

1. `/action` stores a pending approval with a random `approval_token` and returns the token **once**.
2. `/approvals` lists records without tokens.
3. `/approve/{id}` requires the token (`require_token=True`) and compares it with `secrets.compare_digest`.
4. A successful decision clears the stored token and sets `approved` or `rejected`; replaying or reusing an old token fails with `403`, and a non-pending record returns `409`.

## API compatibility and safety

- `/api/*` routes remain the canonical legacy surface; `/api/v1/*` mounts the same router. Response shapes are not removed.
- Auth is fail-closed: if `AGENTSHIELD_API_KEY` is unset, API routes return `503` unless `AGENTSHIELD_DEV=1` (health is exempt).
- All errors use `{"error": {"code", "message"}}` and include `X-Request-ID`.
- The dashboard keeps `esc()` on every `innerHTML` interpolation and renders API failures per panel.
- Request bodies are capped at 256 KB; per-IP token-bucket rate limiting is configurable via `AGENTSHIELD_RATE_LIMIT` (requests/minute).
- Every response carries security headers (CSP with `frame-ancestors 'none'`, `nosniff`, `DENY` framing, `no-referrer`, HSTS, COOP) from `app/main.py:176-196`.
- SQLite runs in WAL mode with one reused connection per thread and a 3 s busy timeout.

## Storage

| Table | Purpose |
| --- | --- |
| `events` | Append-only, SHA-256 hash-chained audit: `ingest`, `action_check`, `action_approval`, `outbound_leak`, `canary_issued`; indexed by `(kind, id)`; stores `prev_hash` + `hash` |
| `approvals` | Persistent HITL records: action, decision, task, status, note, token |
| `action_ids` | Duplicate/replay guard; a reused action ID returns `409` |
| `origins` | Persisted provenance + origin snapshot JSON so taint survives a restart |
| `canaries` | Issued canary tokens so leak detection survives a restart |
| `agents` | Scoped agent keys: `id`, `name`, `scopes`, `key_lookup`, PBKDF2 `key_hash`, `disabled` |

Origin snapshots (source, trust, score, verdict, top findings) are written through to the `origins` table and embedded into each `action_check` event so `/trace` can explain old decisions. On startup the migration backfills `prev_hash`/`hash` for legacy rows and rehydrates the taint tracker and canary registry.

## Observability

- `/api/v1/metrics` — uptime, sampled requests, p50/p95 latency, event counts by kind, action outcomes.
- `/api/v1/trace/{id}` — action, decision, origin chain, rules fired, human-readable summary.
- Structured JSON request logs with request IDs.

## Scaling and limitations

- Durable security state (origins, canaries, approvals, hash-chained events, agent keys) lives in SQLite, so a single-node restart does not drop taint. Rate-limit buckets and the key-verification cache remain in-process; externalize them before scaling horizontally.
- SQLite is a single-node store; move to Postgres for multi-tenant or high-write deployments.
- Regexes are English-centric with basic Spanish/French/German/Hinglish coverage; enable the LLM judge or add domain rules for production. The external benchmark quantifies the gap (19.2% direct-jailbreak recall versus 100% in-domain).
- This is a guardrail, not a sandbox: pair it with OS/network isolation and least-privilege tool credentials.

## Quality gates

- `pytest -q --cov=app --cov=sdk --cov-fail-under=85` — 95 tests, 92% line coverage.
- `ruff check` and `ruff format --check app sdk`.
- `mypy app sdk` (light config, `ignore_missing_imports`).
- `python scripts/quality_gate.py` — one command for tests, coverage, lint, types, bandit, secret scan, repo size, and `pip-audit` (CI runs this).
- `python scripts/fuzz.py` — 132 mutated attacks, 30 benign; exits non-zero under 80% detection or on any false positive.
- `python scripts/benchmark.py` — built-in original/held-out sets plus the vendored `deepset/prompt-injections` corpus, fully offline.

## Extending

- **New detection rule:** add an entry to `RULES` in `app/rules.py`; keep it bounded and add positive/benign tests.
- **New tool:** extend `TOOL_BASE_RISK` and `tool_keywords`, add policy entries, and extend the `ActionRequest.tool` literal.
- **New policy control:** add a validated key in `app/policy.py` and a decision branch in `decide()`.
- **New judge provider:** add `_call_<provider>` in `app/llm_judge.py` and a branch in `judge_text()`.
