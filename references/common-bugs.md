# Common Bug List

- **Regex DoS / slow paths**: unanchored or backtracking-heavy regex on user input; no timing test on 200 KB input.
- **Missing timeouts**: external/HTTP calls hang forever; add a timeout to every call.
- **String-built SQL**: f-string / `%` / `+` into `execute()` → injection. Use parameterized queries.
- **shell=True / eval / exec**: command/code injection risk. Avoid entirely.
- **innerHTML with untrusted text**: XSS. Use `textContent` and escape output.
- **CORS `*` / `debug=True` in production-like code**: over-exposure.
- **Weak hashes**: md5/sha1 for security purposes. Use sha256+.
- **Hardcoded secrets / PII**: API keys, tokens, passwords in code. Use `.env` + `.env.example`.
- **500 for bad input**: return 4xx for client errors.
- **Test coupling**: shared global state / real DB across tests → flaky suite. Use temp DB per test and reset state in fixtures.
- **Live API dependence in tests/demo**: breaks offline and when the key is missing. Use seeded, deterministic data with fallbacks.
- **Size creep**: datasets, node_modules, model files push past the cap. Check `scripts/check_size.py` every step.
- **No security test for a new input path**: every new input needs an abuse-case test.
