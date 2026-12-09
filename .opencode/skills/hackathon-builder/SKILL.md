---
name: hackathon-builder
description: End-to-end playbook for planning and building a hackathon project solo or in a small team under a fixed time limit (6-48 hours) and a repo size cap. Use this skill whenever the user mentions a hackathon, competition, challenge, problem statement, judging criteria, "PromptWars", demo day, MVP in N hours, or says "build this in X hours", "help me pick an idea", "make a build plan", "pitch", or "submission", even if they don't say "skill". It covers decoding the rubric, idea scoring, a demo-first build plan, a persistent MEMORY.md, threat modeling, secure and clean-code standards, a one-command quality gate (tests, lint, SAST, dependency audit, secrets, size), a demo fallback, and the pitch and submission pack. It also folds in proven hardening and UI patterns when relevant: persisted security state, scoped hashed keys, a fail-safe LLM judge, a tamper-evident audit chain, offline external benchmarks, framework adapters, multilingual fuzz, and a demo-first dashboard.

The skill ships with its own bundled tooling under the project root: `scripts/` (`init_project.py`, `quality_gate.py`, `security_audit.py`, `secret_scan.py`, `check_size.py`), `assets/` (`MEMORY_TEMPLATE.md`, `agents/{code-reviewer,tester,judge}.md`), and `references/` (`security-hardening.md`, `code-quality.md`, `judging-and-pitch.md`, `stack-picker.md`, `common-bugs.md`). The dev toolchain (pytest, pytest-cov, ruff, mypy, bandit, pip-audit) is declared in `requirements-dev.txt`; `quality_gate.py` resolves each tool from the venv's `Scripts/bin` folder next to the running Python, then falls back to PATH.
---

# Hackathon Builder

Goal: ship a **working, demoable, honestly-measured** project that scores well against the judging rubric, within the time and repo-size limits. Winning is mostly: real problem + working demo + clear story + proof it works.

Keep replies short and direct unless the user asks for detail. Do not narrate process the user did not ask for.

## 0. Operating rules (always)

1. **Memory first.** At session start read `MEMORY.md`. If absent, run `python scripts/init_project.py <dir>` (bundled) or copy `assets/MEMORY_TEMPLATE.md`. After every finished step, update it (checklist, status, decisions, bugs fixed, test status, changelog). Never delete history.
2. **Verify as you build.** Tests written with the code; run the full suite plus `python scripts/check_size.py` at every step; max 3 fix attempts per failure, then log in MEMORY.md, simplify, move on. Never leave the suite red.
3. **Demo-first, not layer-by-layer.** Get an ugly end-to-end happy path working by ~25% of the time, then deepen. Never build all backend first and UI last.
4. **Offline-first.** The demo must run with no internet and no API key. LLM/API calls are optional layers with timeouts and fallbacks.
5. **Feature freeze at 80% of time.** The last 20% is polish, bugs, deploy, video, submission. No new features.
6. **Small and light.** No model files, datasets over a few hundred KB, node_modules, or heavy ML libs in the repo. Respect the size cap (default target: under 3 MB, hard limit 8 MB).
7. **Secure by default.** Threat-model in setup (15 min), apply the baseline in `references/security-hardening.md` from the first route, never retrofit. Untrusted input (users, files, LLM output) is data, never code, markup, SQL, or shell.
8. **Quality bar.** Follow `references/code-quality.md`: thin routes, pure testable core, typed and validated boundaries, specific error handling, no dead code. Lint and types clean at every step.
9. **Gate every step with one command:** `python scripts/quality_gate.py` must be GREEN to commit. SKIP means a tool is missing: install it (`pip install ruff bandit pip-audit pytest pytest-cov mypy`), do not ignore it.
10. **Be honest.** Small hand-built benchmarks are fine if labeled. Never fake results, never claim what is not built.

## 1. Intake (10 minutes, ask only what is missing)

Also capture: data sensitivity (any PII/real users?), auth needed?, LLM/API calls?, public deploy?. These drive the threat model.

Collect, asking at most one question if something blocks progress:
- Problem statement, theme, **judging criteria** (get the actual rubric; if none, use the default in `references/judging-and-pitch.md`)
- Hard limits: hours, repo size, solo/team, required tech or APIs, submission format (repo, video, deck, live link)
- Builder skills and preferred language; hardware/network constraints
- Deadline timestamp. Write it into MEMORY.md as the single clock.

If the user pastes screenshots of the problem page, extract rubric, deadlines, and rules from them.

## 2. Decode the rubric

Turn the criteria into a scoring table: each criterion, its weight, and the single feature/demo moment that proves it. Every feature in the plan must map to a criterion. Features that map to none get cut. Save as `PLAN.md` section "Rubric map".

## 3. Pick the idea (council or score)

Generate 5-7 ideas. Score each 1-5 on: **real future/current pain, who gets hurt (clear victim), feasibility in the time, demo-ability (shows value in 30s), originality, rubric fit**. Eliminate anything needing hardware, large data, or unavailable access. Present as a short ranked list with one-line pitch, build difficulty, and wow level. Recommend one. Let the user choose.

Optionally run `/llm-council` on the feature set (pros/cons, cut or keep) before locking scope.

## 3b. Threat model (15 min, mandatory)

Write `PLAN.md` section "Security": assets, entry points, attacker types, top 5 abuse cases, each with a control and a test (template in `references/security-hardening.md`). Abuse cases that are demo-able (injection blocked, XSS inert, rate limit hit) become part of the pitch.

## 4. Scope with MoSCoW and a cut ladder

- **Must**: the vertical slice that proves the idea (input, core logic, visible output, one defense/insight).
- **Should**: polish and trust (audit log, explanations, metrics).
- **Could**: stretch (integrations, extras).
- **Won't**: write it down so you stop re-debating it.
Write an explicit **cut order** (what to drop first when behind).

## 5. Pick a light stack

Defaults in `references/stack-picker.md`. Rules: one language where possible, stdlib or tiny deps, SQLite or JSON files, single-file frontend (vanilla JS/HTML) unless the user is fluent in a framework, serve UI from the same backend (no CORS pain), pin versions, include `requirements.txt`/`package.json` and a one-command run.

## 6. Time budget (percentages, scale to total hours)

| Phase | Share | Output |
|---|---|---|
| Setup, threat model, guardrails, memory | 5% | repo, quality gate, MEMORY.md, SECURITY section |
| **Walking skeleton** (input to output, ugly, end-to-end) | 14% | demoable thread, even if fake inside |
| Core engine (the hard, differentiating part) | 28% | real logic + tests |
| Enforcement/trust/explainability layer + security controls | 11% | the "why it is better" part, hardened boundaries |
| Demo scenarios + seeded data + benign/negative cases | 10% | repeatable demo and honest numbers |
| UI polish and dashboard | 11% | judge-ready screens |
| Benchmark / proof / metrics | 5% | measurable claim |
| Freeze, review pass, security release gate, fresh-clone test, deploy | 8% | works on a clean machine |
| Pitch, video, README, SECURITY.md, submission | 6% | submission pack |
| Buffer | 2% | slack |

**Checkpoints:** 25% walking skeleton demoed to yourself; 50% core works with tests and quality gate green; 75% full demo flow passes plus 20-min self code review and security review (see `references/code-quality.md`); 80% feature freeze; 90% submission pack drafted; final 5% submit (never submit in the last 5 minutes; target 60-90 minutes early).

## 7. The step template (use for every step in PLAN.md)

```
STEP N: <name> (time-box)
Goal:
Tasks:
Verify: (exact commands, tests, manual checks)
Done when:
Memory update: (what to record)
```

Always include: tests first or alongside (including a security test for any new input path), `python scripts/quality_gate.py` GREEN, commit message `step N: name`.
Add a `Security:` line to each step naming the inputs touched and the control applied.

## 8. Verification toolkit

- Unit tests per module; one **end-to-end test** for the demo path; one **negative/benign test set** (to measure false positives or regressions).
- `scripts/quality_gate.py` runs everything: pytest, ruff, bandit, pip-audit/npm audit, `security_audit.py` (SQLi, shell=True, eval, XSS sinks, CORS *, debug=True, weak hashes, missing timeouts), `secret_scan.py` (add `--history` before pushing), `check_size.py`.
- **Fresh-clone test** (clone to temp dir, install, test, run, open UI) before submission.
- Per-test isolation: temp DB per test, reset global state in fixtures.
- Timing tests for anything with regex or parsing (no slow paths on 200 KB input).
- Treat hostile/untrusted input as data: escape in the UI (`textContent`), validate schemas and sizes, return 4xx not 500.
- **Security tests:** one per abuse case (injection, XSS, oversize body, IDOR, rate limit, missing secret, prompt injection). Fuzz parsers with random and hostile strings.
- Coverage 80% on core logic; do not chase 100%.
- Common bug list in `references/common-bugs.md`.

## 9. Demo engineering (this wins hackathons)

- A **30-second wow moment** first: show the harm, then the fix, side by side.
- **Seeded, deterministic scenarios** with a "reset" button; no dependency on live APIs.
- **Fallback chain:** live demo, then local recorded screen capture, then screenshots. Record the backup video **before** the final hour.
- One-command start (`make demo` or `python run.py`), with the browser opening automatically.
- Rehearse twice with a timer. Prepare for tech failure: second browser tab with the recording ready.
- Optional: deploy a free public link (see `references/stack-picker.md`), but never make the demo depend on it.

## 9b. Responsible build checks

Full controls live in `references/security-hardening.md`. Minimum: no real secrets or PII in the repo; use `.env` (git-ignored) plus `.env.example`; fake data only; license file (MIT unless told otherwise); credit libraries and datasets; for security/AI projects, run attack simulations only in a sandbox with mock bank/mailbox and never against real systems.

## 10. Submission pack

Produce (templates in `references/judging-and-pitch.md`): `SECURITY.md` (threat model, controls, tested abuse cases, known limits), `ARCHITECTURE.md` (diagram plus data flow), README (problem, who gets hurt, solution, architecture, run in 5 commands, results, limits, roadmap), `DEMO_SCRIPT.md` (60-second and 3-minute versions), deck outline (8 slides), demo video script (under 2 minutes unless told), screenshots, top-10 judge Q&A, and a one-paragraph description for the form. If the hackathon is prompt-themed, also keep `PROMPTS.md` logging the prompts used and why they work.

## 11. Risk register (create in PLAN.md, revisit at each checkpoint)

List top 5 risks with mitigation, e.g. scope creep (freeze rule), API failure (offline fallback), demo crash (backup video), integration bugs (skeleton early), size limit (check every step), security regression late (gate every step), dependency/typosquat or API-key leak (pin, audit, scan history), burnout (sleep/food breaks scheduled in solo long builds: 10 min per 90 min).

## 12. Prompt for an AI coding agent (paste in Claude Code / Cursor / etc.)

```
Read PLAN.md fully, then MEMORY.md. Work strictly step by step. For each step: write/extend
tests (including security tests), implement with validated inputs, parameterized
queries, escaped output and no secrets in code, run `python scripts/quality_gate.py`, fix failures (max 3 attempts each, then log in MEMORY.md and
simplify), update MEMORY.md, commit "step N: name". Do not start the next step until green.
Keep the project light, offline-capable, and under the size cap. Follow references/code-quality.md and references/security-hardening.md. Never use eval/exec, shell=True, string-built SQL, or innerHTML with untrusted text. Honor the feature freeze.
Start at the first unchecked step.
```

## 12b. Review subagents (auto-installed to `.claude/agents/`)

`init_project.py` installs three independent, read-mostly subagents from `assets/agents/`: **code-reviewer**, **tester**, **judge**. The builder invokes them automatically; the user never has to call them. If the environment has no subagent support, run each role as a separate pass using the same file as the prompt.

| When | Who | Purpose |
|---|---|---|
| After every step commit | `code-reviewer` + `tester` (parallel) | quality, security, reproducible bugs |
| 50%, 75%, after freeze, pre-submit | `judge` | unbiased score and only high-value changes |

**Independence (judge):** it is a stranger. It gets the repo and rubric only, never prior scores, MEMORY.md, commit history, or effort. It cannot edit files, scores from scratch each run, and credits only what it can observe and verify. Involvement in the project never raises a score.

**Builder protocol for feedback:**
1. Never pass prior scores or narrative to the judge. Never argue with it or ask for a re-score without code changes.
2. Triage each finding: accept if it has evidence (file:line or repro), is reproducible, and affects correctness, security, demo reliability, or points >= 2. Reject style taste, speculation, and anything violating the feature freeze.
3. Fix BLOCKER/HIGH first, accept "Do now" judge items in order, skip "Do if time" unless slack remains. After the freeze: bugs, security, demo reliability, docs only.
4. One review round per step (no loops): fix accepted items, rerun `quality_gate.py`, move on.
5. Log every finding in MEMORY.md "Review log": source, finding, accepted/rejected, reason, commit. Log judge scores in "Judge log" for trend only (the judge never reads it).

## 13. Reusable hardening patterns (proven; fold in when the project touches these areas)

These are the upgrades that most reliably move a security/AI project from "demo" to "judged production-grade". Each is small, offline-testable, and demo-able. Apply the ones that fit the problem; do not bolt on all of them.

1. **Persist security state, don't keep it in RAM.** Taint provenance, trust snapshots, and issued canaries must survive a restart. Write through to SQLite/JSON on every change and rehydrate on startup. Test: write, new process, assert rehydrated. (In-memory state is the #1 "works in demo, fails in review" gap.)
2. **Scoped, hashed API keys per caller.** Don't share one global key. Issue per-agent/per-client keys with scopes (`ingest`, `action`, `admin`), store a PBKDF2 hash + a lookup digest (never the raw key), and record the caller identity in the audit log. Keep a legacy admin key for compatibility. Test: wrong scope → 403, revoked key → 401, duplicate id → 409.
3. **LLM-as-judge must fail safe.** Give every LLM call a hard wall-clock timeout, a circuit breaker (N failures / cooldown window) that downgrades to the deterministic rule layer, and structured `*_fallback` logs. The judge may only *raise* risk, never lower a deterministic block. Test: simulate timeout and repeated failure; assert fallback and no hang.
4. **Tamper-evident audit log.** SHA-256 hash-chain each event (`hash = H(prev_hash + canonical_payload)`), migrate/backfill legacy rows, and expose `GET .../audit/verify` returning `{valid, first_bad_id, checked}`. Test: valid chain passes; mutate a row → verify reports the first bad id.
5. **Offline external benchmark, honestly reported.** Vendor a small public corpus under `data/` (with license + source note) and run it with no network. Report in-distribution *and* out-of-distribution numbers separately, including false-positive count and p95 latency. Never present OOD recall as if it were the headline claim.
6. **Framework adapter with graceful fallback.** Ship one thin adapter (e.g. a LangChain guarded-tool wrapper) that calls your core and degrades cleanly when the optional dependency is absent. Import-guard it so the base install stays light; test with the dep stubbed out.
7. **Multilingual / obfuscation fuzz.** Extend the fuzz mutator set beyond English (casing/spacing, polite paraphrase, other languages incl. Hinglish/Hindi-English templates, zero-width/unicode tricks). Report per-mutator detection and false positives on a benign set; keep the benign FP rate at zero.
8. **Demo-first dashboard (see also §9).**
   - **One escaped HTML sink.** All dynamic markup flows through a single `mount(el, html)` helper; every interpolated value passes through `esc()`. This keeps XSS review trivial (one `innerHTML =` line, not dozens).
   - **Event delegation, not inline `onclick`.** One document-level listener dispatching on `data-*` attributes; fewer XSS/injection surfaces and survives re-renders.
   - **Re-runnable deterministic scenarios.** Suffix content/action ids with a per-run token so a judge can repeat any demo without tripping duplicate-id/replay guards (a 409 on the second run looks like a bug on stage). Deterministic outcomes, a reset button, seeded data.
   - **Inline one-time approval, no `window.prompt`.** Return a one-time token to the operator who just ran the scenario and offer an inline approve/reject; retire the buttons once decided.
   - **Don't clobber in-progress input.** If a page polls/auto-refreshes, skip re-rendering a container while the user is typing in it and restore input values after re-render (a token typed then wiped by a 3 s poll is a real demo bug).
   - **Health pill + live metrics.** Poll an auth-exempt `/health` for an online/degraded/offline pill; show allowed/approval/blocked/scans/p95 from metrics.
   - **Accessibility and motion.** Dark/light themes, visible focus, `aria-live` regions for results, `prefers-reduced-motion` respected.

## Workflow when the skill triggers

1. Intake, decode rubric, ask which idea (or recommend one).
2. Scaffold with `scripts/init_project.py`.
3. Produce `PLAN.md` using sections 2-7 plus the threat model (3b) and the time budget scaled to the user's hours.
4. Offer the agent prompt (section 12) and start building if the user wants.
5. Throughout: update MEMORY.md, verify every step, run reviewer and tester after each step, call the judge at its checkpoints, honor the freeze.
6. At 75%: self code review + security review. Before submit: `quality_gate.py` GREEN, `secret_scan.py --history` clean, deployed build has debug/demo shortcuts off.
7. At the end: submission pack (with SECURITY.md) and fresh-clone verification.

Read `references/security-hardening.md` and `references/code-quality.md` at setup and at the 75% checkpoint. For stack choices, common bugs, and pitch templates, read the other files in `references/` only when needed.
