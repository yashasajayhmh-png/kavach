# Judging Criteria & Pitch Templates

## Default rubric (use if the hackathon provides none)
| Criterion | Weight | Proof (demo moment) |
|-----------|--------|---------------------|
| Real problem / who gets hurt | 25% | 30s "harm then fix" wow moment |
| Working demo | 25% | live end-to-end flow, seeded scenarios |
| Technical quality / security | 20% | tests, quality gate, controls |
| Originality / rubric fit | 15% | differentiator visible in demo |
| Pitch / story / submission | 15% | README, deck, video, Q&A |

Every feature in the plan must map to a criterion. Features that map to none get cut. Save as `PLAN.md` section "Rubric map".

## Submission pack
Produce these (files live at repo root unless noted):

- **SECURITY.md** — threat model, controls, tested abuse cases, known limits.
- **ARCHITECTURE.md** — diagram plus data flow.
- **README** — problem, who gets hurt, solution, architecture, run in 5 commands, results, limits, roadmap.
- **DEMO_SCRIPT.md** — 60-second and 3-minute versions.
- **Deck outline** — 8 slides (1 problem, 2 who gets hurt, 3 solution, 4 demo, 5 architecture, 6 security/controls, 7 results, 8 ask/roadmap).
- **Demo video script** — under 2 minutes unless told otherwise.
- **Screenshots** — judge-ready screens.
- **Top-10 judge Q&A** — short answers.
- **One-paragraph description** — for the submission form.
- **PROMPTS.md** — if prompt-themed, log prompts used and why they work.

## Demo script structure (60s)
1. Show the harm (5s): attack succeeds on an unprotected agent.
2. Show the fix (10s): same attack against AgentShield is blocked.
3. The "why" (15s): taint + policy + DLP layers.
4. Proof (20s): seeded scenarios PASS, benchmark numbers, quality gate green.
5. Close (10s): one-command start + repo link.

## Demo fallback chain
live demo -> local recorded screen capture -> screenshots. Record the backup video before the final hour. Rehearse twice with a timer; keep a second browser tab with the recording ready.

## Pitch rules
- Keep replies short and direct unless the user asks for detail.
- Be honest: label small benchmarks; never fake results; never claim what is not built.
- Never submit in the last 5 minutes; target 60-90 minutes early.
