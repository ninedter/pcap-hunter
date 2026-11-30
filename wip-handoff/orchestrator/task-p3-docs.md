### Phase 3 — package "documentation" (docs/API.md from OpenAPI, manuals, README, CHANGELOG)

1. Generate `docs/API.md`'s endpoint reference from the Integrations API OpenAPI (`app.api.app:create_app`): add
   `scripts/export_api_openapi.py` (deterministic JSON → `docs/api/openapi.json`) and a renderer producing the markdown
   reference section between markers in `docs/API.md` (keep the hand-written narrative parts), plus a test that fails
   when the committed docs drift from the app (like the UI OpenAPI snapshot test from Phase 2).
2. Update `docs/en/workbench-manual.md` + `docs/zh-TW/workbench-manual.md` (Taiwan wording) for everything Phases 0–2
   changed: egress policy (offline default, intel-only, full; upgrade notice; what is skipped), optional UI launch token,
   streaming uploads + limits, job deadline/partial results, retention TTLs (case/capture/carved; preserve flag), config
   key volume + backup, JA3 evidence persistence, new detectors (notice/files/http, IOC export of file hashes), chart
   omission note. Remove the "(changing in this release)" placeholders.
3. README (EN + `docs/zh-TW/README.md`): link `docs/install-prebuilt-image.md`, fix stale v3 wording (Reports Refresh,
   Settings → Data & retention, `data/sample.pcap` → `tests/fixtures/e2e_small.pcap`), note Linux bind-mount ownership
   (`./data` must be writable by uid 1000), remove IOCScorer mentions if any, update the architecture/dependency notes
   (Streamlit is an optional legacy extra — another agent is doing that now; describe it), legacy manuals' retention text.
4. `CHANGELOG.md`: an "Unreleased" section summarising Phases 0–4 by theme with user-visible impact and upgrade notes
   (offline default!, new key volume, removed runtime deps, data migrations are automatic + back up first).
5. Link checker: keep/extend a `scripts/check_doc_links.py` + test so CI catches broken relative links.
**You own:** `docs/**` (except `docs/reviews/**` and `docs/benchmarks/**`), `README.md`, `CHANGELOG.md`, the two new
scripts + tests. **Do not edit:** app code, frontend, CI (report the CI line to add for the drift test if it isn't
covered by the normal pytest run).
