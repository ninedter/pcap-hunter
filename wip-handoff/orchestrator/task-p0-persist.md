### Phase 0 — package A "persistence truth": B1, B2, B4, strict blob encoder

Read the B1, B2 and B4 rows of the "Verified bugs and quick fixes (Phase 0 batch)" table in the plan, plus the
"strict blob encoder" bullet under Phase 0.

1. **B1 — agent-submitted analyses lose the beacon table in the PDF.** The agent broker
   (`app/agents/spool.py`, where it builds `session_artifacts={... "beacon_records": ...}`) stores beacons only in
   `session_artifacts`, while the PDF route (`app/api/routers/cases.py`, `features["beacon_records"]`) reads
   features. The worker path (`app/api/queue.py`) sets both. Fix it so the broker writes the same shape as the
   worker, AND make the PDF route fall back to `session_artifacts["beacon_records"]` for rows already saved.
   Regression test: an analysis saved through the broker path produces a PDF/HTML with the beacon table.
2. **B2 — correlations and the attack timeline are never persisted.** `Analysis` (`app/database/models.py`) has no
   field for them; the workbench (`app/web/state.py`) always sends `attack_timeline: []`; the workbench/API PDF
   omits the correlation, timeline and geo sections the legacy PDF had.
   - Add persisted fields for correlation results and the attack timeline to `Analysis` + repository storage
     (compressed JSON blobs like the other blob columns; add the columns the same way the repository already
     adds/upgrades columns for existing DBs — old rows must still load, with empty values).
   - Populate them from every writer that has the data: worker `_persist_analysis` path in `app/api/queue.py`,
     the agent broker in `app/agents/spool.py`, and the legacy Streamlit save path if it calls the same model.
     Correlations come from `correlate_indicators` / `PipelineResult`; the timeline from the narrator
     (`app/analysis/narrator.py`). Store JSON-safe dicts (convert dataclasses such as `CorrelationSignal`
     explicitly — see the AGENTS.md "historical bug patterns").
   - `app/web/state.py`: send the persisted timeline (and correlations if the payload has a slot) instead of `[]`.
     Don't redesign the payload — Phase 2 adds typed contracts.
   - Workbench/API PDF (`app/api/routers/cases.py` → `app/reports/pdf_generator.py`): pass correlations, timeline
     and geo data so those sections render. Extend `tests/test_pdf_integration.py::test_html_contains_every_expected_section`
     (and/or a new test) with production-shape data proving the sections appear.
3. **B4 — deleting a case leaves workbench uploads on disk.** Case delete (`app/api/routers/cases.py`) unlinks
   `{case_id}.pcap` but workbench uploads are `{case_id}_{n}.pcap|.pcapng` (`app/web/app.py`, `upload_pcaps`).
   Delete all of that case's uploads with an exact-prefix match that cannot hit another case whose ID merely
   starts with the same text (e.g. case `abc` must not delete `abc2_1.pcap`; use a strict pattern such as
   `^<escaped case_id>_\d+\.(pcap|pcapng)$`). Also remove that case's per-run dirs `data/zeek/<case>_<uuid8>/`
   and `data/carved/<case>_<uuid8>/` if the run-dir naming makes that unambiguous. Test both.
4. **Strict blob encoder.** `Repository._compress_json` (`app/database/repository.py`) uses `json.dumps` with the
   default `allow_nan=True`, so NaN/Infinity (common from pandas) are written as invalid JSON. Scrub non-finite
   floats recursively (→ `None`, also handle numpy scalar types if they can reach it) and encode with
   `allow_nan=False`. Test: a payload containing NaN/inf/-inf round-trips to `None` and the stored bytes are strict JSON.

**You own:** `app/agents/spool.py`, `app/database/models.py`, `app/database/repository.py`,
`app/api/routers/cases.py`, `app/reports/pdf_generator.py`, the persistence section of `app/api/queue.py`
(`_persist_analysis` and the analysis-assembly helpers around it), `app/analysis/narrator.py` (only if needed),
the `attack_timeline` part of `app/web/state.py`, and tests for these.
**Do not edit:** `app/pipeline/*` (another agent), `app/web/state.py::public_config`, the LLM-settings section of
`app/api/queue.py` (`_llm_settings`-style env resolution) and the process-pool section at the bottom of
`app/api/queue.py`, `app/api/settings.py`, `docker-compose.yml`, `Makefile`, CI, requirements files, README.
