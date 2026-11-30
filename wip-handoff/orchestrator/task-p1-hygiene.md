### Phase 1 — package D "evidence hygiene": SEC-3 migration, SEC-5, REL-3 retention TTLs, SEC-4 launch token

Read SEC-3/B3, SEC-4, SEC-5 and REL-3 in the plan. Phase 0 added a secret-redaction helper for OSINT error strings
(B3) — find it (`git log --oneline -30`, `grep -rn redact app/`) and reuse it.

1. **SEC-3 — redact secrets already stored.** Existing `analysis.osint` rows may contain provider keys inside
   `_error` strings. Add an idempotent startup migration in `app/database/repository.py` (run once, recorded in the
   DB — use `PRAGMA user_version` if the repository doesn't already have a migrations marker; if it does, follow it)
   that rewrites affected rows through the redaction helper, plus read-side redaction in the case/evidence APIs as
   defence in depth. Test with a DB created by the current schema containing a row with `?key=SECRET` in an error.
2. **SEC-5 — PDF narrative accepts raw HTML from LLM output.** `app/reports/pdf_generator.py` runs
   `markdown.markdown` on LLM text and then strips tags with a regex blacklist. Escape HTML in the input before
   markdown conversion (so only markdown-generated tags exist) and drop reliance on the blacklist; keep headings/
   tables/code rendering. Tests with injected `<img src=x onerror=...>`, `<a href="javascript:...">`, `<style>`,
   `<div id="...">` that imitates a report section, and markdown links with `javascript:` URLs.
3. **REL-3 — retention split.** `app/api/gc.py` + `app/api/app.py` GC: separate TTLs for cases (saved analyses),
   raw captures (uploads), and carved files, each configurable (constants in `app/config.py` + env vars; 0 = keep
   forever), honouring `PCAP_HUNTER_PRESERVE_SAVED_DATA` (as Phase 0 redefined it: it preserves saved cases).
   Document the defaults in README EN + `docs/zh-TW/README.md` (Taiwan wording). Tests with fake mtimes.
4. **SEC-4 — `/api/ui` is unauthenticated to local non-browser clients.** Add an optional Jupyter-style launch
   token to the workbench (`app/web/app.py` / `app/web/security.py`): when `PCAP_HUNTER_UI_TOKEN` is set (or
   `PCAP_HUNTER_UI_AUTH=token`, which generates a random token at startup and logs the one-time launch URL),
   every `/api/ui` route requires an HttpOnly, SameSite=Strict, Path=/ session cookie obtained by visiting
   `/?token=<token>` once (constant-time compare, then redirect to `/` without the token in the URL). Default is
   OFF so `make docker-up` keeps working unchanged; document how to enable it for shared hosts / jump boxes and add
   a commented line to `docker-compose.yml`. The SPA needs no token handling beyond the cookie (check `fetch` calls
   use same-origin credentials). Keep the existing Host allow-list / Origin / Sec-Fetch-Site / CSP checks. Tests:
   off → unchanged; on → 401 without cookie, cookie after token exchange works, wrong token rejected, the token
   never appears in responses or logs except the startup launch line.

**You own:** `app/database/repository.py` (migration only), case/evidence API read paths for redaction
(`app/api/routers/cases.py`, `app/agents/evidence.py` if it returns osint), `app/reports/pdf_generator.py`
(narrative rendering only), `app/api/gc.py`, the GC part of `app/api/app.py`, `app/web/security.py` + auth wiring in
`app/web/app.py`, `docker-compose.yml` (one commented env line), README retention/auth sections, `app/config.py`
(new constants), tests.
**Do not edit:** `app/pipeline/*`, `app/security/*` (another agent adds modules there), `app/api/queue.py`,
upload handling and run-options code in `app/web/app.py`, `app/web/state.py`, frontend files.
