# Stack Picker — defaults for a light, offline-capable hackathon stack

## Defaults (used unless the user is fluent elsewhere / requires otherwise)
- **Language**: Python 3.12 (one language where possible).
- **Backend**: FastAPI + Pydantic v2 (typed, validated boundaries).
- **DB / storage**: SQLite (single file) or plain JSON files — no separate server.
- **Frontend**: single-file vanilla HTML/JS served by the same backend (no CORS pain).
- **Realtime**: none needed; use polling if the demo needs it.
- **LLM / API**: optional layer with timeouts and fallbacks; demo must work offline with no API key.
- **Packaging**: pinned `requirements.txt`, one-command run (`python run.py` or `make demo`).
- **Tests**: pytest + pytest-cov.
- **Lint / types / SAST**: ruff, mypy, bandit.
- **Deps audit**: pip-audit.
- **Secrets scan**: secret_scan.py.

## Rules
- One language where possible.
- Stdlib or tiny dependencies only.
- Pin versions.
- No model files, datasets over a few hundred KB, node_modules, or heavy ML libs in the repo.
- Respect the size cap: default target under 3 MB, hard limit 8 MB.
- Offline-first: demo runs with no internet and no API key.

## Optional public deploy
- Vercel (FastAPI framework preset, `vercel.json`) — but never make the demo depend on it. Keep a local fallback.
