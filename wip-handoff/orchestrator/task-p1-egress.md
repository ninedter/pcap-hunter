### Phase 1 — package B "egress policy": SEC-2 (+ rDNS bounds from REL-2)

Read SEC-2 and REL-2 in "Security & reliability (beyond Phase 0)" and the Phase 1 bullets/acceptance in the plan.

Today workbench runs hard-code `osint_enabled: True` (`app/web/app.py`), PTR (rDNS) lookups run for every public
IP even with OSINT off (`app/api/queue.py::_run_osint_stage`), and nothing records what left the machine.

1. **Policy model.** Add `egress_policy` with three values, as a `str` Enum in one module (e.g.
   `app/security/egress.py`):
   - `offline` — no rDNS, no OSINT provider calls, no cloud LLM. A *local* LLM endpoint is still allowed (loopback,
     `host.docker.internal`, RFC1918/ULA hosts, the LM Studio default); subscription CLIs (`claude -p`,
     `codex exec`) and api.openai.com/api.anthropic.com count as cloud and are blocked.
   - `intel-only` — rDNS + OSINT allowed, cloud LLM blocked (local LLM allowed).
   - `full` — everything allowed.
   One function decides, e.g. `allows(policy, EgressKind.RDNS|OSINT|CLOUD_LLM)` + `is_local_llm_endpoint(url)`.
   Default: `offline`, as the plan recommends. It's a saved setting (`cfg_egress_policy` in `DEFAULT_CONFIG`) with a
   per-run override.
2. **Wire it through every surface.** `PipelineOptions` (`app/pipeline/runner.py`) + the job options dict; the
   workbench run endpoint (`app/web/app.py`, replace the hard-coded `osint_enabled: True` with policy-derived
   values); the Integrations API (`app/api/routers/pcaps.py` + `app/api/models.py`: accept `egress_policy`, keep
   `osint_enabled` working as a backward-compatible field and define how the two combine; update `docs/API.md`);
   agent submissions stay `offline` (check `app/agents/submission.py` / `worker.py`); the worker's OSINT/rDNS stage
   and LLM stage (`app/api/queue.py`) must check the policy, and the LLM client factory must refuse a cloud
   provider under `offline`/`intel-only` with a clear, non-fatal pipeline warning (new `WARNING_*` code).
   Legacy Streamlit (`app/main.py`): keep it working; honouring the policy there is optional.
3. **rDNS bounds (REL-2 part).** Behind the policy, cap rDNS to the top-N public IPs (reuse the OSINT ranking,
   constant `RDNS_MAX_IPS` in `app/config.py`), add a negative cache for failures within a run, a breaker that stops
   after K consecutive timeouts, and a total time budget; record skipped counts as a warning/coverage note.
4. **Provenance.** Record the effective policy and what actually went out (counts of rDNS lookups, OSINT
   requests per provider, LLM provider/endpoint class local|cloud) with each analysis — use the existing provenance
   / `capture_metrics` mechanism (`app/agents/provenance.py`, analysis fields) rather than a new table — and show it
   in the workbench payload (`app/web/state.py`).
5. **Frontend.** In the React run-setup (`prototype-friendly-ui/src/App.jsx`, `workbench.js`): a clear three-way
   egress control (default from settings), plus the saved default in Settings; show the effective policy on the
   analysis view. Defang URLs/domains/IPs in rendered LLM output in the React view and the PDF narrative
   (`hxxp://`, `example[.]com`) so they are not clickable. Keep `npm run build:web` and `npm run test:ui` green;
   add tests in `prototype-friendly-ui/tests/`.
6. **Acceptance test (required):** an `offline` run through the headless runner + worker OSINT/LLM stages, with
   `socket.getaddrinfo`, `socket.gethostbyaddr`, `socket.create_connection`, `requests.Session.request` and the
   httpx transport patched to fail the test, makes zero DNS/HTTP calls (except to an explicitly local LLM stub, if
   you include one). Plus unit tests for policy decisions and `is_local_llm_endpoint`.

**You own:** new `app/security/egress.py`, `app/pipeline/runner.py` (options only), the OSINT/rDNS and LLM stages of
`app/api/queue.py`, `app/pipeline/osint.py` (only if needed for gating), `app/llm/` client factory gating,
`app/web/app.py` run-options code, `app/web/state.py` (provenance display), `app/api/routers/pcaps.py`,
`app/api/models.py`, `app/utils/config_manager.py` (`DEFAULT_CONFIG` entry only), `app/config.py` (new constants),
`prototype-friendly-ui/src/*`, `docs/API.md`, and tests.
**Do not edit:** parser subprocess call sites in `app/pipeline/{zeek,carve,pyshark_pass,tls_certs,pcap_count}.py`,
`app/pipeline/yara_scan.py`, upload handling in `app/web/app.py`, `app/reports/*` except the defanging helper call
in the PDF narrative (coordinate: keep it to one call), `app/api/gc.py`, `app/database/*`, `docker-compose.yml`.
