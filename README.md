# AgentShield — AI Agent Firewall

AgentShield is a lightweight, fast, defense-in-depth firewall for AI agents. It protects tool-using agents against indirect prompt injection, untrusted data taint propagation, privilege escalation, and sensitive data/canary exfiltration.

## Architecture

1. **Normalizer (`app/normalizer.py`)**: NFKC normalization, zero-width character stripping, HTML comment & invisible CSS text extraction, Base64 decoding, and suspicious query-param URL detection.
2. **Rule-Based Injection Scanner (`app/rules.py`, `app/scanner.py`)**: Weighted pattern matching across instruction overrides, role/delimiter spoofing, prompt-leak attempts, stealth commands, and exfiltration directives, plus an optional LLM judge (`app/llm_judge.py`).
3. **Taint Tracker (`app/taint.py`)**: Tracks `trusted` vs `untrusted` provenance for every ingested `ContentItem` (`user`, `system`, `email`, `web`, `document`, `tool_output`).
4. **Risk & Policy Engine (`app/risk.py`, `app/policy.py`, `policy.yaml`)**: Scores proposed tool actions (`send_payment`, `send_email`, `share_file`, `delete_file`, `web_request`, `read_file`) and enforces `allow`, `require_approval` (HITL), or `block`.
5. **Outbound Leak Guard & Canary Tokens (`app/dlp.py`)**: Issues canary tokens and scans outbound parameters/text (including URL-decoded and Base64-decoded views) for canary leaks, API keys, private keys, SSNs, and Luhn-validated credit cards.
6. **Audit Log & Dashboard (`app/audit.py`, `static/index.html`)**: SQLite-backed event log and a zero-dependency web dashboard at `/`.

## Quickstart

```powershell
# Run tests
.\.venv\Scripts\python.exe -m pytest -q

# Run benchmark
.\.venv\Scripts\python.exe scripts\benchmark.py

# Run CLI demo
.\.venv\Scripts\python.exe scripts\demo.py

# Start server + dashboard
.\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000
```

Then open http://127.0.0.1:8000 in your browser.

## Key API Endpoints

- `GET /api/health` — health check
- `POST /api/scan` — scan raw text for prompt injection
- `POST /api/ingest` — scan & register a `ContentItem` with taint tracking
- `POST /api/action` — evaluate a proposed `ActionRequest` (`allow` / `require_approval` / `block`)
- `POST /api/approve/{action_id}` — approve or reject a pending HITL action
- `POST /api/canary` — issue a canary token
- `POST /api/dlp/scan` — scan outbound text for secrets/PII/canaries
- `GET /api/scenarios` & `POST /api/scenarios/{id}/run` — list and run built-in attack/benign scenarios
- `GET /api/events` — view SQLite audit log
