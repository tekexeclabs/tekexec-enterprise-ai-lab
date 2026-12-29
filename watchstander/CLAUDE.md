# Watchstander: rules for AI-assisted work

This file is public. Keep it free of credentials, usernames, keys and serial numbers.

1. **Read-only.** The sensor only reads from lab devices. No config changes, no write API calls,
   no `enable`, no `configure`. New device calls must be read-only and named in the PR.
2. **No secrets in code, logs, output, tests or commits.** Secrets live only in root-only files
   under `/etc/watchstander/` on mon1, or, for API keys used on the laptop (`NVD_API_KEY`,
   `WATCHSTANDER_ANTHROPIC_API_KEY`, `WATCHSTANDER_SNOW_INSTANCE`, `WATCHSTANDER_SNOW_USER`,
   `WATCHSTANDER_SNOW_PASSWORD`), in the git-ignored `watchstander/.env`, loaded with
   `uv run --env-file .env`.
   Never open `.env`; never read, print or copy secrets during development.
   Tests use fake values from `tests/fixtures/`.
3. **No identifying device data in output.** Never print or store serial numbers, service tags,
   SKUs, UUIDs or MAC addresses. Extract only the fields you need; never print raw replies.
   Errors are reported as a short class (`timeout`, `auth`, `http-500`), never exception text.
4. **Deterministic code.** No LLM calls, no randomness at runtime. Same input, same output.
   This holds for the sensor, matching and scoring. LLM calls are allowed only in `console/ai`,
   called from `console/know/explain.py`; their output is validated against the evidence and
   never changes a score, a band or a device.
5. **No connections to lab devices from development or tests.** All tests use mocks/fixtures.
6. **PRs only.** Work on a branch, open a PR, never commit to `main`, never merge.
7. **Label facts vs assumptions** in docs and PRs: a fact was verified (say how and when);
   anything else is an assumption or "Must check".
8. **Minimum Viable Complexity.** Add a dependency or abstraction only when a task needs it.
9. **Risk classes** (from the master instructions §7.4). State the class of every change in the PR.
   - **R1:** styling, docs, small refactors.
   - **R2:** new or changed endpoint, connector, parser or UI flow. The PR needs an ownership
     note: what, why, where, how it runs, what it talks to, failure modes, how to see failures in
     logs, tests, rollback.
   - **R3:** auth, authorization, DB grants, secrets, redaction, action executor, anything that
     changes a device, firewall rules, Terraform. The PR needs an ownership note, 3 explain-back
     questions, and a tested rollback.
