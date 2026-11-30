# p1-hygiene recheck

Reviewed clean `wt/p1-hygiene` tip `18a289e` against the four findings in `.agent-review-final.md`. Read-only repository review; no Docker.

1. **FIXED — report rewrite retention.** `app/api/gc.py:74-79` includes `report_updated_at` in both eligibility checks. A real `save_analysis` report rewrite on a 10-day-old analysis kept the case under a 1-day TTL.
2. **FIXED — selection-to-deletion race.** `app/api/gc.py:111-121` rechecks eligibility after `BEGIN IMMEDIATE`, then deletes related rows on that same connection. A second-connection case update between the candidate scan and recheck kept the case; the writer-lock regression test passed.
3. **FIXED — legacy carved TTL fallback.** API GC and runner now use `app/utils/retention.py:13-33`. With only `PCAP_HUNTER_API_ARTIFACT_TTL_DAYS=0`, both resolve to zero and keep a 31-day-old run directory; `7` resolves to 604800 seconds and prunes it.
4. **FIXED for the reported lock and unbounded scan.** `app/database/repository.py:216-255` checks the completed version before acquiring a write lock, fetches at most 200 blobs, and processes them outside the write transaction. Startup succeeded with a 100 ms connection timeout while another connection held a writer lock after migration; the 450-row batch/resume test passed.

**New issue — Major — `app/database/repository.py:238-242,286-296` (also `:727`).** The migration scans only rows whose `osint_json` is non-NULL and advances a rowid cursor. If an older NULL row receives OSINT through `save_analysis` while a later legacy row is being processed, the cursor passes the older row and sets `user_version=1`. A temporary-DB probe using the real `save_analysis` path confirmed the raw dummy `key=SECRET` remained stored after migration completed; repository reads redact it. This leaves a stored-secret exposure during concurrent startup and analysis work. Redact before `save_analysis` compresses OSINT and cover this interleaving in a regression test; ensure any migration completion claim accounts for rows populated behind the cursor.

Touched tests: `tests/api/test_gc.py`, `tests/test_osint_secret_migration.py`, `tests/test_pipeline_runner.py`, `tests/test_pdf_generator.py`, and `tests/test_web_token_auth.py`: **84 passed**. `git diff --check` passed.

**Verdict: FIX AGAIN.**
