# Phase 2 architecture foundation — implementation design

> This document records the project at the revision reviewed. For current installation, clone the repository and run `make docker-up` as shown in the [quick start](../../README.md#quick-start).

Date: 2026-11-30 (Asia/Taipei). Source checkout: `wt/p2-design` at `a0e4e4a` before this document. This is a design, not an implementation. The current state below was checked against symbols in this checkout; no line reference from the earlier reviews is assumed to be current. Phase 0 work is underway in separate worktrees and Phase 1 follows it, so merge against those results before editing shared code. **INFERRED** marks a proposed compatibility policy or an outcome that the current code cannot establish.

Source plans: [multi-model review](2026-11-30-multi-model-review.md), Phase 2 items 1–6, and [earlier improvement research](2026-10-03-improvement-research.md). Keep the loopback workbench and key-authenticated Integrations API as separate FastAPI apps.

## 1. Current-state map

### Saved `Analysis`: four constructors, one report update

`Analysis` is the dataclass in `app/database/models.py::Analysis`; `CaseRepository.save_analysis` in `app/database/repository.py` writes it and the IOC replacement set. `app/main.py::_run_single_pcap_pipeline` and its foreground/batch handlers populate Streamlit session state; **`main.py` does not construct an `Analysis`**. The two legacy constructors are `app/ui/cases_tab.py::_quick_save_analysis` and `_add_current_analysis_to_case`. `app/ui/background_analysis.py::submit_background_analysis` submits through the same API worker path, so it is not a fifth constructor.

| Field or derived data | API/workbench/legacy background: `app/api/queue.py::_persist_analysis` | Agent broker: `app/agents/spool.py::collect` | Legacy quick save: `app/ui/cases_tab.py::_quick_save_analysis` | Legacy add to case: `app/ui/cases_tab.py::_add_current_analysis_to_case` |
| --- | --- | --- | --- | --- |
| `id`, `case_id`, time | New random ID from repository; `job.case_id`; dataclass UTC default | Deterministic `<job.id>_analysis`; `job.case_id`; `completion_time` UTC | Random ID; newly created `Case`; dataclass UTC default | Random ID; selected `case.id`; dataclass UTC default |
| `pcap_path`, `pcap_hash` | Job path; `_sha256_file` | Job path; verified `expected_hash` | Session `__pcap_path`; empty hash | Session `__pcap_path`; empty hash |
| `packet_count`, `features` | Pipeline result; adds `features["beacon_records"]` | Worker `result` dict; **does not** add beacon records to `features` | Session `__total_pkts`, `features` | Same session fields |
| `osint`, `report` | OSINT/rDNS result and `summary_narrative` | `{}` and `""` by offline policy | Session `osint` and `report` | Same session fields |
| `yara_results`, `dns_analysis`, `tls_analysis` | Worker stage outputs; empty DNS/TLS become `None` | Worker `result` values | Session values | Session values |
| `attack_mapping` | Recomputed with `ATTACKMapper.map_analysis` **inside persistence**, even if LLM stage already computed it | Trusts `data["attack_mapping"]` from `PipelineResult.to_dict` (pipeline mapping precedes broker YARA) | Existing session mapping, coerced with `to_dict` | Same |
| `capture_metrics` | Recomputed with `build_capture_metrics`, without `correlations` in input | Trusts worker's result metrics; pipeline computed them before broker YARA | Existing session metrics | Same |
| `session_artifacts` | Provenance, bounded Zeek tables and paths, carved items, beacon rows, warnings, stages, duration, PTR map; **not** derived JA3 rows/summary | Only stages, warnings, beacon rows, trusted `broker_provenance`; no Zeek tables, carve metadata, PTR map, duration or derived JA3 from worker payload | `_current_session_artifacts`: Zeek tables/paths, carved, beacons, warnings/stages, PTR map; no JA3 rows/summary despite live session values | Same |
| IOC set | `repo.extract_iocs(analysis)` then save | Same | Same | Same |
| `correlations`, attack timeline | Neither field exists on `Analysis`; `_run_llm_stage` computes correlations only for prompt context, and only when LLM enabled. `app/web/state.py::_dashboard_state` returns `attack_timeline: []`. | Neither persisted; agent worker has no OSINT and no finalization pass | Session correlations are computed in `app/main.py`, but not saved; `app/main.py` builds a chart timeline without assigning `st.session_state["attack_timeline"]` | Same |

`app/api/queue.py::_run_llm_report_job` is an **update** of an existing `Analysis`: it reconstructs a `PipelineResult` from saved fields, changes report/stages/warnings and calls `save_analysis` again. Preserve `report_updated_at` semantics in `CaseRepository.save_analysis` and the cached-PDF freshness check in `app/api/routers/cases.py::_report_source_timestamp`. The latter's `build_case_report_response` currently gets beacons only from `features["beacon_records"]` and passes neither correlations nor timeline to `PDFReportGenerator.generate`; Streamlit's direct PDF call in `app/main.py` does pass live correlations and a session timeline value (usually unset).

**Zeek retention hole:** `app/api/queue.py::_run_llm_stage` reads raw `result.zeek_log_paths["ssl.log"]` through `extract_ja3_from_zeek_tables` for every LLM generation, including report regeneration from `_run_llm_report_job`; `app/ui/cases_tab.py::_restore_expensive_derived_state` re-reads the same log for one case or calls `extract_ja3_from_multiple_runs` for a batch. Both fail to reconstruct JA3 after per-run Zeek directories are pruned. The saved `zeek_tables` are bounded display samples, so they cannot recover the full JA3 rows. `app/main.py` computes live JA3 rows/summary for single and batch runs but `_current_session_artifacts` omits them. `app/agents/worker.py::process` sends `PipelineResult.to_dict()` plus features; `to_dict()` omits Zeek paths and derived JA3, so the broker cannot read the isolated worker's logs after collection. A search of `app/api/queue.py`, `app/ui/cases_tab.py` and `app/agents/*` found no other reopen/report-regeneration reader of raw Zeek paths; the agent evidence serializer deliberately excludes `zeek_log_paths`.

### Settings resolution and run options

| Location/symbol | Current resolution and observable mismatch |
| --- | --- |
| `app/config.py` module constants | Reads `PCAP_HUNTER_DATA_DIR`, LLM and OSINT key environment variables at import time; `DATA_DIR` is cwd-relative `data` resolved to absolute. |
| `app/utils/config_manager.py::{DEFAULT_CONFIG,ConfigManager.load}` | Merges defaults into decrypted saved JSON, including nonempty `cfg_llm_provider`, model, language and context window. `cfg_*` stored keys can therefore mask environment fallbacks. Key-file location and encryption are separate settings. |
| `app/web/app.py::{_pipeline_options,_apply_settings_update,_coerce_setting,_destination_key}` | Workbench submission reads saved packet limit and OSINT top-N, hard-codes stage flags/OSINT on; settings PUT validates and binds stored secrets to endpoint origin. `discover_llm_models` resolves unsaved draft versus stored keys, then calls `resolve_llm_api_key`. |
| `app/web/state.py::{public_config,_dashboard_state,build_workbench_state}` | Decrypts saved config for public projection and map home; `public_config` filters a copied sensitive-key list. Bootstrap also reads preservation environment flag. |
| `app/api/queue.py::{_load_osint_keys,_load_llm_settings,resolve_llm_api_key,_run_yara_stage}` | Worker loads config again for OSINT/LLM/rules after the job was queued; keys fall back to env; LLM secret fallback is origin-bound. `JobSubmission.options` carries only part of the effective run configuration. |
| `app/pipeline/osint.py::resolve_cache_enabled` | Explicit arg, then live Streamlit session, then saved `cfg_osint_cache_enabled`, then false. This is intentionally distinct from bare-mode Streamlit session access. |
| `app/ui/config_ui.py::{init_config_defaults,save_config,load_config,_active_provider_credentials}` and `app/main.py::cfg_get` | Legacy session values come from saved config or env/defaults, then can be edited; `cfg_get` uses truthiness, so 0/false/empty values can fall through. `main.py` also builds foreground `PipelineOptions` and OSINT keys directly. |
| `app/api/routers/pcaps.py::submit_pcap`, `app/agents/submission.py::submit`, `app/agents/worker.py::process` | Integrations API accepts form overrides; agent path forces offline settings and 200,000 packet cap; worker independently builds `PipelineOptions`. |
| `app/api/settings.py::APISettings.from_env`, `app/api/deps.py::get_settings`, `app/ui/background_analysis.py::get_background_queue` | Server host/auth/worker/TTL and legacy queue sizing are deployment settings, not case run settings. Keep that boundary. |
| `app/utils/binary_discovery.py::find_bin`, `app/llm/client.py`, `app/llm/subscription.py`, `app/llm/subscription_cli.py` | Per-tool binary and provider transport environment resolution remains outside run evidence; `RunSettings` should capture effective values needed for a run without exposing secrets in `run_profile`. |

### Data-root paths and SQLite connection sites

The path inventory includes all current app-owned defaults under `data/`; input paths supplied by users and bundled package assets are separate. In particular, repository DB defaults **do not use** `C.DATA_DIR` today.

| Path/site | Current computation |
| --- | --- |
| `app/config.py::{DATA_DIR,CARVE_DIR,ZEEK_DIR,ALLOWED_PCAP_DIRS}` | `DATA_DIR` env/cwd; `carved`, `zeek`; allowed roots also `pcaps/` and `/data`. |
| `app/pipeline/runner.py::{_derive_run_id,run_pipeline,_prune_stale_run_dirs}` | Per-run `C.ZEEK_DIR / run_id` and `C.CARVE_DIR / run_id`, pruned under base dirs. |
| `app/main.py` foreground intake, `app/ui/upload.py::save_uploaded_pcaps`, `app/ui/config_ui.py` cleanup | Writes legacy uploads directly in `C.DATA_DIR`; creates/cleans `C.ZEEK_DIR` and `C.CARVE_DIR`. |
| `app/web/app.py::{UPLOADS_DIR_DEFAULT,_uploads_dir}`, `app/api/routers/pcaps.py::{UPLOADS_DIR_DEFAULT,_uploads_dir}`, `app/api/app.py::_gc_loop`, `app/api/routers/cases.py::{_reports_dir,delete_case}`, `app/api/gc.py::gc_sweep` | Repeated cwd-relative `data/api_uploads`, `data/carved`, `data/reports` with independent upload/artifact/report env overrides. Delete and GC recompute these roots. |
| `app/database/repository.py::CaseRepository.__init__`, `app/api/key_repository.py::KeyRepository.__init__`, `app/api/deps.py::{get_repo,get_key_repo}`, `app/ui/api_keys_tab.py::_get_key_repo` | Default DBs are repository-root `data/cases.db` and `data/api_keys.db`; `PCAP_HUNTER_API_DB_PATH` overrides **both** when API deps build them. |
| `app/pipeline/osint_cache.py::get_osint_cache`, `app/pipeline/rdns_cache.py::get_rdns_cache` | Cwd-relative `data/osint_cache.db` and `data/rdns_cache.db` unless caller supplies path. |
| `app/pipeline/yara_scan.py::YARAScanner.__init__`, `app/agents/provenance.py::capture_provenance` | Candidate rule roots are package `app/data/yara` plus `C.DATA_DIR / "yara_rules"`, or configured directory; preserve package rules as read-only assets. |
| `app/utils/yara_rules.py::{YARARuleManager,_default_rules_dir}` | Resolves bundled `app/data/yara` rules, which are package assets rather than writable data-root contents. |
| `app/agents/spool.py::{spool_root,input_root,output_root}` | Cwd-relative `data/agent-spool` with three independent env overrides. The isolated worker explicitly requires `/job/inbox`, `/job/results`, and `/job/work` in `app/agents/worker.py::main`; these are sandbox mounts, not host data-root descendants. |
| `app/llm/subscription_cli.py::BRIDGE_TOKEN_FILE_DEFAULT`, `app/llm/subscription_bridge.py::main` | Host subscription bridge token defaults to `data/.subscription-bridge-token`; its CLI `--token-file` overrides it. Treat the token as a protected path, not run evidence. |
| `app/web/app.py::_allowed_capture_path`, `app/main.py::validate_pcap_path` | Resolve caller paths and compare against `C.ALLOWED_PCAP_DIRS`; centralization must retain containment checks, including symlinks. |

Four direct `sqlite3.connect` sites exist in app code: `app/database/repository.py::CaseRepository._get_conn` (30 s timeout, `sqlite3.Row`, busy timeout, WAL at initialization); `app/api/key_repository.py::KeyRepository._get_conn` (Row, WAL at initialization); `app/pipeline/osint_cache.py::OSINTCache._get_conn`; and `app/pipeline/rdns_cache.py::RDNSCache._get_conn` (both thread-local, `check_same_thread=False`, WAL/busy timeout, corruption recovery). `app/agents/registry.py::AgentRegistry.connection` wraps `repo._get_conn` and starts `BEGIN IMMEDIATE` for writes; it is not a fifth connection constructor. `app/api/feed.py::_register_sql_helpers` configures a borrowed connection. Current foreign-key enforcement is off in the case repository: `delete_case` manually removes children and evidence; switching it on is a separate migration with behavioral consequences.

### Persisted structured payloads and read paths

| Stored value | Producer | Consumers and current encoding |
| --- | --- | --- |
| `analyses.{features,osint,yara,dns,tls,attack_mapping,capture_metrics,session_artifacts}_json` | Four constructors through `CaseRepository.save_analysis` | `_row_to_analysis`, `_flow_count`, `get_case`, UI state, PDF, IOC feed, agent evidence; gzip-compressed JSON bytes, with raw JSON fallback in `_decompress_json`. No per-blob version. `report_md`, timestamps and IOC rows are scalars, not JSON blobs. |
| `jobs.options_json` | `InProcessJobQueue.enqueue` and direct SQL in `app/agents/submission.py::submit`; legacy background adds `_origin` and report `_job_type` | `app/api/queue.py::_job_options`, worker, recovery/dispatch; `app/agents/spool.py::{AGENT_JOB_SQL,job_options}`, `app/ui/background_analysis.py::_job_options`, `app/web/state.py::_serialize_jobs`, agent routes. Plain JSON object, no version; broker SQL uses top-level `_agent_id`. |
| `jobs.result_json` | `app/api/queue.py::_worker_run` / `_run_llm_report_job`, `app/agents/spool.py::collect`; also repository update helpers accept caller bytes | `app/api/routers/jobs.py::get_job_result`, `app/agents/routes.py::job_status`, `app/ui/background_analysis.py`; bytes in BLOB; workbench does not poll it. Worker stores `PipelineResult.to_dict`, agent stores compact `{analysis_id,case_id,offline,evidence_saved}`. No version. |
| `evidence_snapshots.manifest`, `evidence_records.record` | `app/agents/evidence.py::EvidenceService.capture`, invoked inside `CaseRepository.save_analysis` transaction | `EvidenceService.manifest/query/record`, `/api/ui` evidence routes and `/api/v1` agent routes. Canonical JSON text; manifest already has string `schema_version: "1"`; record has none. Snapshot and record IDs hash content and rows are immutable. |
| `agent_keys.{permissions,cases}`, `agent_retries.response` | `app/agents/registry.py::{create,remember}`, plus case-grant update in `app/agents/submission.py` | `AgentRegistry::{list,authenticate,retry}`, submission; canonical JSON lists or response object, no version. `agent_state.cursor_key` is hex scalar. |
| `osint_cache.data` | `app/pipeline/osint_cache.py::{set,set_batch}` | `OSINTCache.get`; JSON text, no version. `rdns_cache.hostname` is text scalar. |
| Saved configuration file | `app/utils/config_manager.py::ConfigManager.save` and both settings adapters | `ConfigManager.load/get`; JSON mapping with encrypted secret values, no schema version. The config key file is key material, not a JSON payload. |
| Agent spool `request.json`, `results/<job>.json`, isolation/provenance JSON | `app/agents/spool.py::dispatch`, `app/agents/worker.py::process`, trusted supervisor | Broker/supervisor consume bounded files. Provenance already carries a version; these are protocol messages, not SQLite blobs, and require coordinated producer/consumer version checks. |

### All `/api/ui` endpoints and SPA consumers

`app/web/app.py::create_app` mounts `app/web/agent_routes.py::router`. Core handlers currently return `JSONResponse` without response models. The exception is agent creation's Pydantic **request** model imported from `app/agents/routes.py`; response typing is still absent. All JSON errors use FastAPI `detail` except settings PUT's structured 422. Exact success shapes below are current top-level shapes; the nested dashboard and case/job shapes follow this table.

| Route and current success payload | SPA consumer |
| --- | --- |
| `GET /api/ui/bootstrap[?analysis_id=]`: `{version,capture_count,analysis_complete,active_case_id,active_case_title,active_analysis_id,dashboard,cases,jobs,config,system}` | `prototype-friendly-ui/src/workbench.js::useWorkbench.refresh`; `App.jsx` screens consume resulting workbench fields; `privacy.js::sanitizeWorkbenchPayload` may project them. |
| `GET /api/ui/cases/{case_id}`: full `Case.to_dict()` (nested full analyses and notes) | No current SPA fetch; route remains public API contract. |
| `GET /api/ui/cases/{case_id}/report.pdf`: PDF bytes | `App.jsx` report download link. |
| `GET /api/ui/geo/continents`, `/countries?continent=`, `/cities?country=`: `{items: string[]}` | `workbench.js::getGeoItems`, `App.jsx` location controls. |
| `GET /api/ui/geo/location?country=&city=`: `{latitude: number,longitude: number}` | `workbench.js::resolveGeoLocation`, `App.jsx` location controls. |
| `GET /api/ui/whois?target=`: `{target,kind: "IP"|"Domain",record: JSON object}` | `workbench.js::lookupWhois`, `App.jsx` indicator detail. |
| `POST /api/ui/cases`: `{id: string}` (201) | `workbench.js::createCase`, `App.jsx` Cases. |
| `POST /api/ui/cases/{case_id}/notes`: `{id: number,content: string}` | `workbench.js::addNote`, `App.jsx` Cases. |
| `POST /api/ui/uploads?include_llm=` and `POST /api/ui/paths`: `{case_id:string,jobs:[{job_id:string,name:string}]}` (202) | `workbench.js::{submitCaptures,submitPaths}`, `App.jsx` Analyze. |
| `GET /api/ui/jobs`: `{jobs: UiJob[]}` | `workbench.js::pollJobs`; status changes trigger bootstrap refresh. |
| `GET /api/ui/settings`: `public_config()` mapping (non-secret saved config plus `configured_providers`) | No direct SPA fetch; bootstrap `config` is the usual settings source. |
| `PUT /api/ui/settings`: `{saved:true}` optionally `cleared_keys:string[]`, `notice:string`; validation 422 `{detail,errors:[{field,message}]}` | `workbench.js::saveSettings`, `settingsFeedback.js`, `App.jsx` Settings. |
| `POST /api/ui/llm/subscription-status`: `{provider,cli,cli_label,installed,logged_in,subscription,version,transport,ready,message,models}` | `workbench.js::checkLlmSubscription`, `App.jsx` LLM settings. |
| `POST /api/ui/llm/models`: `{models:string[],message:string}` (also this shape on 502) | `workbench.js::discoverLlmModels`, `App.jsx` LLM settings. |
| `GET /api/ui/agents`: `{items:[{id,name,expires_at,revoked,rpm,daily_requests,daily_submissions,permissions,case_ids}]}`; `POST /api/ui/agents`: `{id,key,name,permissions,case_ids,expires_at}` (201); `DELETE /api/ui/agents/{actor_id}`: empty 204 | `prototype-friendly-ui/src/AgentsSettings.jsx` only. `key` is shown once. |
| `GET /api/ui/analyses/{analysis_id}/evidence`: `{schema_version:"1",analysis_id,snapshot_id,items,returned_count,total_matching,next_cursor,coverage,warnings,untrusted_data:true}` with `kind=evidence|flows` | `EvidenceExplorer.jsx` pages and `workbench.js::exportEvidence`; `evidenceExport.js` follows cursor/snapshot. |
| `GET /api/ui/analyses/{analysis_id}/evidence/{evidence_id}?snapshot_id=`: one evidence/flow record JSON object (`id`, analysis/snapshot IDs, source hash, investigate URL and type-specific fields) | `EvidenceExplorer.jsx` deep link/details. |

`app/web/state.py::{_serialize_cases,_serialize_jobs,_dashboard_state,public_config,build_workbench_state}` constructs bootstrap. `CaseSummary` rows are `{id,title,description,status,severity,tags,created_at,updated_at,analysis_count,ioc_count,note_count,analyses:[{id,name,packet_count,flow_count,ioc_count,analyzed_at}],notes:[Note.to_dict]}`. `UiJob` is `{id,case_id,name,status,stage,progress,completed_stages,total_stages,stage_progress,stage_message,submitted_at,started_at,finished_at,error}`. Dashboard fields are `risk, packets, flows, alerts, beacons, yara_issues, cert_issues, protocols, traffic, top_talkers, top_ips, top_domains, map_flows, evidence, evidence_total` (only present for a selected analysis), `packet_sizes, inter_arrivals, heatmap, sankey, network, attack_timeline, report, stages, warnings, raw_flows, attack_mapping, osint_rows, dns_analysis, tls_analysis, yara_results, capture_summary, protocol_distribution, endpoint_ranking, traffic_replay, home`. The no-analysis branch omits `evidence_total`; `workbench.js::emptyDashboard` supplies 0. `evidence` is capped at 100, `raw_flows` at 250, and replay at 2,000; `/evidence` is the complete paged inventory. Current `attack_timeline` is always `[]` in this route.

## 2. Target design and compatibility rules

### Module boundaries and one finalization path (items 1–2)

Proposed layout (new names are design signatures):

```text
app/contracts/{blobs.py,analysis.py,tls.py,ui.py}
app/services/{analysis.py,settings.py,paths.py}
app/database/{connection.py,migrations.py,case_store.py,analysis_store.py,job_store.py,evidence_store.py,repository.py}
app/web/{app.py,state.py,agent_routes.py}  # adapters and UI projection only
app/api/queue.py, app/agents/spool.py, app/ui/cases_tab.py  # adapters to services
```

`app/contracts` imports only stdlib/Pydantic; `app/services` may call pipeline, analysis, threat intel and database; `app/database` imports stdlib, contracts and its own models but never agents, web, API or UI. Its existing `app.utils.logger.get_logger` import is replaced by stdlib `logging.getLogger` in this extraction. Keep `CaseRepository` as the facade and its public methods, `_get_conn`, and `_db_path` until callers/tests are migrated. Move evidence snapshot **storage/capture** into `database/evidence_store.py` and call it in the same transaction as `save_analysis`; `app/agents/evidence.py::EvidenceService` delegates to that store. This removes the existing repository → agents import without weakening snapshot atomicity, immutable triggers, cancellation trigger, digest or cursor semantics.

```python
# app/contracts/analysis.py
@dataclass(frozen=True)
class Ja3Evidence:
    records: list[dict[str, JsonValue]]  # all derived JA3/JA3S rows, not a display sample
    summary: dict[str, JsonValue]         # analyze_ja3_results production shape
    coverage: Literal["complete", "not_run", "unavailable"]

@dataclass(frozen=True)
class FinalizationInput:
    case_id: str
    pcap_path: str
    pcap_hash: str
    packet_count: int
    features: dict[str, JsonValue]
    osint: dict[str, JsonValue]
    yara_results: dict[str, JsonValue] | None
    dns_analysis: dict[str, JsonValue] | None
    tls_analysis: dict[str, JsonValue] | None
    beacon_records: list[dict[str, JsonValue]]
    zeek_tables: dict[str, list[dict[str, JsonValue]]]
    zeek_log_paths: dict[str, str]
    ja3: Ja3Evidence
    carved_items: list[dict[str, JsonValue]]
    stages_run: list[str]
    warnings: list[str]
    duration_seconds: float | None
    report: str
    provenance: dict[str, JsonValue] | None
    rdns_map: dict[str, str]
    analysis_id: str | None = None
    analyzed_at: datetime | None = None

# app/database/models.py::Analysis: append these to its existing dataclass fields
class Analysis:  # existing fields omitted from this design sketch
    correlations: list[dict[str, JsonValue]] | None = None
    attack_timeline: list[dict[str, JsonValue]] | None = None

# app/services/analysis.py
def finalize_analysis(source: FinalizationInput, *, repo: CaseRepository) -> Analysis:
    """Compute final derived evidence, construct the only new Analysis, save atomically."""

def update_analysis_report(
    analysis: Analysis, *, narrative: str, stages: list[str], warnings: list[str], repo: CaseRepository
) -> Analysis:
    """Update a saved narrative; preserve capture findings and report freshness semantics."""
```

Adapters normalize `PipelineResult` or legacy session state **before** calling `finalize_analysis`; the service never imports Streamlit, HTTP or agent modules. `queue._persist_analysis` becomes a compatibility wrapper and keeps its present warning/`analysis_id` behavior; agent `collect` still verifies input hash/isolation, uses deterministic ID/time and catches only the cancellation integrity error; legacy quick/add actions still control case creation and UI navigation. All call the one service. In `finalize_analysis`, compute `CorrelationResult` with production-shaped beacon `DataFrame`, flow asymmetry, `ATTACKMapper` after YARA/OSINT, `build_capture_metrics` with correlations, and `AttackNarrator.create_timeline`. Serialize correlations using `CorrelationResult.to_dict()` and events using `TimelineEvent.to_dict()`; store `[]` when a detector ran and found none, `None`/coverage warning when it could not run. Normalize beacon records into both `features["beacon_records"]` and `session_artifacts["beacon_records"]` for current PDF/UI compatibility. Persist `ja3.records`, `ja3.summary` and `ja3.coverage` in the versioned `session_artifacts` blob as `ja3_records`, `ja3_analysis` and `ja3_coverage`; never treat the saved Zeek log path or its bounded display table as sufficient evidence. Do not silently invent packet times. Store `correlations` and `attack_timeline` as explicit nullable fields on `Analysis` and new columns, expose them in workbench state, and pass them to `PDFReportGenerator.generate` from `build_case_report_response`. Preserve old rows as unknown/missing evidence rather than asserting no findings. Keep LLM prompt construction outside this finalization step; its context may use the same computed objects but `llm_enabled=False` must still produce final correlations, mapping, JA3 and timeline.

`app/contracts/tls.py::certificate_alerts_from_analysis(tls_analysis: Mapping[str, Any] | None) -> list[dict[str, Any]]` takes the current implementation from `app/pipeline/tls_certs.py`. Leave an importing re-export in `tls_certs.py` because existing imports and test patch targets may still use it. Retarget `app/analysis/{correlation,narrator}.py` and `app/threat_intel/attack_mapping.py`. **Correction to the plan:** this alone does not remove every upward edge; `app/pipeline/runner.py` currently imports `app.analysis.visibility.build_capture_metrics`. Move final metrics to the service or keep a documented temporary layering exception until that call is removed.

`app/pipeline/ja3.py::derive_ja3_evidence(zeek_log_paths: Mapping[str, str]) -> Ja3Evidence` is the shared adapter over its current full `ssl.log` parser and `analyze_ja3_results`; it checks whether the log was actually available, distinguishes `complete` with zero rows from `not_run`/`unavailable`, and returns JSON-safe records. The API worker calls it once while the run directory exists, feeds its summary to LLM context and its full result to `finalize_analysis`. The isolated agent worker calls it **before** writing its bounded result file, and the broker validates and passes those fields to finalization; `PipelineResult.to_dict()` alone does not contain the path or JA3 data. Legacy quick/add save serializes the already computed `st.session_state["ja3_df"]` and `ja3_analysis`. Report regeneration and legacy restore read the saved derived rows/summary, never raw Zeek paths; batch restore concatenates and deduplicates saved per-analysis rows, then runs `analyze_ja3_results` on the combined frame to preserve current batch semantics. Historical rows without these keys remain `unavailable` after pruning. Offer an explicit one-time backfill while their logs still exist, with no implicit write during case opening or database migration. If the agent's complete derived rows exceed its current 32 MiB result bound, fail that job explicitly before save rather than silently truncate evidence; a chunked transfer protocol would be a separate measured follow-up.

### Versioned blobs and upgrade-on-read (item 2)

```python
# app/contracts/blobs.py
type JsonValue = None | bool | int | float | str | list[JsonValue] | dict[str, JsonValue]
BlobKind = Literal[
    "features", "osint", "yara", "dns", "tls", "attack_mapping", "capture_metrics",
    "session_artifacts", "correlations", "attack_timeline", "job_options", "job_result",
    "evidence_manifest", "evidence_record", "agent_permissions", "agent_cases",
    "agent_retry", "osint_cache", "saved_config"
]
def encode_blob(kind: BlobKind, payload: JsonValue, *, gzip_bytes: bool = False) -> bytes: ...
def decode_blob(kind: BlobKind, raw: bytes | str | None, *, compressed: bool = False) -> JsonValue | None: ...
def upgrade_blob(kind: BlobKind, version: int, payload: JsonValue) -> JsonValue: ...
```

For a new analysis column, encode UTF-8 JSON `{"schema_version":1,"kind":"features","data":{...}}`, then gzip with the current level 6 and deterministic `mtime=0`; return the **unwrapped** data to `Analysis` callers. The same envelope works for scalar/list JSON in agent grants, retry responses and OSINT cache. `encode_blob` recursively converts supported dataclasses, datetimes and NumPy/pandas scalars at adapter boundaries, scrubs non-finite numbers to `null`, and calls `json.dumps(..., allow_nan=False)`; arbitrary object `str()` fallback is forbidden for evidence. Preserve `None` versus `{}`/`[]` at the column boundary for new writes. Legacy `save_analysis` stored empty dictionaries as SQL `NULL`, so old `NULL` cannot recover that distinction; retain the current field-specific fallback and mark unknown correlation/timeline coverage separately. Limit decompression and nesting before parsing untrusted or restored blobs; unknown future versions raise a typed `UnsupportedBlobVersion` and surface an explicit unavailable-evidence error, never return empty clean data. Old gzip JSON and raw JSON without `schema_version` are version 0; `upgrade_blob(kind, 0, payload)` validates the known shape and returns the equivalent in-memory shape without rewriting rows on read. First re-save writes v1; do not bulk rewrite case history on startup.

**Flat exceptions required by current SQL/external contracts:** keep `jobs.options_json` a top-level object with existing `_agent_id`, `_job_type` and option keys, add top-level `schema_version:1`; broker's `json_extract(options_json,'$._agent_id')` continues to work during transition. Keep `jobs.result_json` fields at the top level for existing `/api/v1/jobs/{id}/result` and agent readers, adding `schema_version:1` and a `kind` discriminator; decode old result bytes on read. Agent spool messages need a separate protocol upgrade: accept current unversioned request/result and existing provenance v1/v2 during rolling deployment, then emit a versioned top-level shape; do not change their trust/bounds checks. `evidence_snapshots.manifest` already carries `schema_version:"1"`; accept numeric/string 1, do not mutate old immutable snapshots. New `evidence_records.record` gets a top-level version when creating a **new** snapshot; never recalculate an existing snapshot's hash/ID. `saved_config` gets a reserved top-level version that `ConfigManager.load` strips before returning `cfg_*` values; retain encrypted secret values unchanged and ensure `app/web/app.py::CONFIG_KEYS` filtering cannot drop the reserved marker on save. Distinguish version of an envelope from the separately versioned provenance/evidence schema.

### `RunSettings.resolve`, `run_profile`, paths (item 3)

```python
# app/services/settings.py
@dataclass(frozen=True)
class LlmRunSettings:
    provider: Literal["lmstudio", "openai", "anthropic"]
    endpoint: str
    model: str
    language: str
    context_window: int
    unlimited_context: bool
    auth_mode: Literal["api_key", "subscription"]
    api_key: str | None  # trusted in-memory value only

@dataclass(frozen=True)
class RunSettings:
    options: PipelineOptions
    egress_policy: Literal["offline", "intel-only", "full"]
    osint_keys: Mapping[str, str]             # never serialized to job/profile
    osint_cache_enabled: bool
    yara_rules_dir: Path | None
    llm: LlmRunSettings

    @classmethod
    def resolve(
        cls, *, explicit: Mapping[str, object], saved: Mapping[str, object],
        environ: Mapping[str, str], policy: CasePolicy | None = None
    ) -> "RunSettings": ...

def run_profile(settings: RunSettings, *, tool_versions: Mapping[str, str],
                rules_sha256: str | None) -> dict[str, JsonValue]: ...

# app/services/paths.py
@dataclass(frozen=True)
class DataPaths:
    root: Path
    cases_db: Path
    api_keys_db: Path
    uploads: Path
    zeek: Path
    carved: Path
    reports: Path
    osint_cache_db: Path
    rdns_cache_db: Path
    yara_rules: Path
    agent_spool: Path
    agent_input: Path
    agent_output: Path
    subscription_bridge_token: Path
    @classmethod
    def resolve(cls, *, root: Path | None = None, environ: Mapping[str, str] | None = None) -> "DataPaths": ...
    def zeek_run(self, run_id: str) -> Path: ...
    def carved_run(self, run_id: str) -> Path: ...
```

Resolve explicit per-job values first, then saved user settings, then environment, then `app/config.py` constants, using **presence** (`is not None`) rather than truthiness so 0, false and blank have their documented meanings. Pass `saved` as raw decrypted **user-set** keys, before `ConfigManager.load` fills `DEFAULT_CONFIG`; add a `load_user_values()` or equivalent origin-aware accessor so a default does not masquerade as a saved value and mask the environment. Preserve Phase 1 egress policy as a hard ceiling: an explicit job cannot loosen a case's offline policy. Reject invalid provider/auth/URL combinations and apply the current origin-bound key rule from `app/api/queue.py::resolve_llm_api_key` and `app/web/app.py::_apply_settings_update`; web model discovery may use an unsaved draft but must not save it. Resolve once at enqueue time and store a **secret-free** effective option snapshot/provenance; worker loads secrets just before calls from a trusted store, rechecks origin and policy, and records if changed. `run_profile` contains effective packet cap, stage flags, egress choice, provider/model/auth mode **without** API keys, tool/rule versions, warning/coverage limits, and a deterministic hash of canonical `json.dumps(profile_without_hash, sort_keys=True, separators=(",", ":"), allow_nan=False)` UTF-8 bytes. That hash can support later checkpoint validity. `APISettings` and local UI presentation preferences stay separate.

`DataPaths.resolve` normalizes env overrides once and guards containment for paths it creates. Keep user-selected capture paths, `PCAP_HUNTER_API_DB_PATH` (which may point outside the data root), explicit agent input/output overrides, and the isolated worker `/job/*` mounts outside that tree. Preserve package `app/data/yara` and web static assets as package resources. Centralize the default computations listed above; retain `C.DATA_DIR`, `C.ZEEK_DIR`, `C.CARVE_DIR` aliases temporarily so existing imports and monkeypatch tests still resolve. Do **not** silently move a populated `cases.db`, `api_keys.db` or cache from its old repository-root/cwd location when `PCAP_HUNTER_DATA_DIR` points elsewhere: detect that condition at startup, explain both paths, and require a documented one-time copy using SQLite backup while writers are stopped. An empty new path must not masquerade as an empty user history. Preserve per-path env overrides where already supported and verify none escape an allowed configured root accidentally.

### Migration runner, repository split, SQLite helper, job kind (items 4–5)

```python
# app/database/connection.py
def connect_sqlite(path: Path | str, *, row_factory: bool = True,
                   check_same_thread: bool = True, timeout_seconds: float = 30.0) -> sqlite3.Connection: ...

# app/database/migrations.py
def migrate_cases_db(conn: sqlite3.Connection) -> int: ...
def migrate_keys_db(conn: sqlite3.Connection) -> int: ...  # separate database when configured
def migrate_combined_db(conn: sqlite3.Connection) -> int: ...  # both repositories use one path

# app/database/models.py
class JobKind(str, Enum):
    ANALYSIS = "analysis"
    LLM_REPORT = "llm_report"
    AGENT_ANALYSIS = "agent_analysis"
    UNKNOWN = "unknown"   # malformed historical options: do not dispatch
```

`connect_sqlite` owns `timeout=30`, `busy_timeout=30000`, `sqlite3.Row`, WAL setup when writable, and per-connection options. The two caches retain their thread-local lifetime, `check_same_thread=False` and corruption-recovery policy; key repository retains its existing default path until the path cutover is explicitly verified. Do not enable foreign keys or alter isolation level as a side effect. Avoid changing SQL helper registration in `app/api/feed.py`.

Run each migration under `BEGIN IMMEDIATE`, re-read `PRAGMA user_version` after taking the write lock, apply individual `execute` statements (not `executescript`, whose transaction behavior can break atomicity), set `PRAGMA user_version = N` in the same transaction and commit; roll back and leave version unchanged on failure. Refuse a database with a future `user_version`. A second UI/API process blocks then sees the completed version. For preexisting `user_version=0` files, introspect `sqlite_master`/`PRAGMA table_info` and add only missing structures; do not assume a uniform historical schema. Migration 1 establishes the current core cases/analyses/IOCs/notes/tags/case_tags/jobs schema plus the existing additive columns/indexes. Migration 2 adds nullable `analyses.correlations_json` and `attack_timeline_json` and `jobs.kind TEXT NOT NULL DEFAULT 'analysis'`; it backfills valid JSON rows with `_agent_id` to `agent_analysis`, `_job_type='llm_report'` to `llm_report`, leaves ordinary jobs `analysis`, and marks malformed or conflicting legacy options `unknown`. Backfill under one transaction using `json_valid` guards. Migration 3 moves agent evidence DDL into the case store, creating its tables/indexes/triggers idempotently **without changing existing immutable snapshot rows or cursor key**; preserve the cancel trigger and `AgentRegistry.ensure_once` compatibility during rollout.

Select a migration profile from canonical DB paths (including resolved symlinks) **before either repository initializes**: `cases` for a case-only file, `keys` for a key-only file, `combined` when `PCAP_HUNTER_API_DB_PATH` makes both paths equal. Each profile has its own monotonic `user_version` sequence and one-row `schema_profile` marker; `migrate_combined_db` runs both component DDL sets under one lock and one version stamp. For old `user_version=0` files, infer the component set from `sqlite_master`; for a new profile, read its marker. A `cases` or `keys` file may be promoted to `combined` under the same transaction after checking the existing schema; incompatible or ambiguous layouts stop with a migration error. The repository constructors retain their public signatures but use the selected profile from the shared `DataPaths`/database bootstrap. Tests must cover opening a case-only DB later as a combined API DB and simultaneous API/UI startup. This profile promotion is **INFERRED** because the current files have `user_version=0` and no profile marker.

Split `CaseRepository` by domain into `case_store.py` (cases, notes, tags), `analysis_store.py` (analysis/IOC/blob hydration), `job_store.py` (job lifecycle/recovery), and `evidence_store.py`. Retain facade method names and transaction semantics, particularly IOC replacement, evidence snapshot capture in the same transaction, `report_updated_at`, compare-and-set terminal writes, and `_flow_count` cache. Existing tests and API code call `repo._get_conn` and read `repo._db_path`; keep them until a later compatibility release.

Make `Job.kind` a first-class persisted field and have `JobSubmission` supply it; `app/agents/submission.py::submit` must set `agent_analysis` in its direct INSERT, legacy report submission must set `llm_report`, ordinary workbench/API jobs use `analysis`. Dispatch, recovery, broker select and `_worker_run` switch on `kind`, never sniff `_agent_id`/`_job_type` after migration except for legacy backfill and a mismatch guard. Agent broker still verifies `_agent_id` principal and isolation receipts. Reject `unknown` jobs with an explicit error rather than accidentally running them in a privileged pool. `jobs.kind` is **job type**, not source (`web`/`api`/`streamlit`)—keep `_origin` or a later origin field separately.

In `app/api/queue.py::InProcessJobQueue`, use a helper that creates `ProcessPoolExecutor(max_workers=..., mp_context=multiprocessing.get_context("forkserver"))` on POSIX where available and `spawn` otherwise; use it both in `__init__` and `_submit`'s broken-pool rebuild. Do not instantiate the fork server at import time. Ensure `_worker_run` and arguments remain picklable and child setup reloads config/DB handles after start. Forkserver fixes inherited lock hazards; it does **not** impose a global limit on the two independent web/API pools. Keep the worker-count/CPU limit behavior fixed by Phase 0 and test concurrent boot/redispatch separately. No Docker-specific code belongs in this helper.

### Typed UI contract and generated client types (item 6)

Use `app/contracts/ui.py` Pydantic v2 models for successful JSON responses. These are the required top-level definitions; each named row model gets `extra="forbid"` and the exact field inventory in the table after the block. Restrict recursive `JsonValue` to the detector documents and WHOIS record, with response-size limits at the projection boundary:

```python
class UiNote(BaseModel):
    id: int | None
    content: str
    created_at: str | None
    updated_at: str | None

class UiAnalysisListRow(BaseModel):
    id: str
    name: str
    packet_count: int
    flow_count: int
    ioc_count: int
    analyzed_at: str

class UiCaseSummary(BaseModel):
    id: str
    title: str
    description: str
    status: str
    severity: str
    tags: list[str]
    created_at: str
    updated_at: str
    analysis_count: int
    ioc_count: int
    note_count: int
    analyses: list[UiAnalysisListRow]
    notes: list[UiNote]

class UiTool(BaseModel):
    name: str
    ready: bool

class UiSystem(BaseModel):
    healthy: bool
    tools: list[UiTool]
    preserve_saved_data: bool

class UiHome(BaseModel):
    lat: float
    lon: float
    city: str
    country: str
    continent: str

class UiCaptureSummary(BaseModel):
    packet_count: int
    flow_count: int
    endpoint_count: int
    parsed_traffic_bytes: int
    parsed_packet_count: int
    capture_file_bytes: int | None
    first_seen: float | None
    last_seen: float | None
    duration_seconds: float | None
    byte_coverage: Literal["complete", "partial", "unknown"]

class UiReplayEvent(BaseModel):
    timestamp: float
    offset_seconds: float
    flow_id: str
    src: str
    dst: str
    sport: int | str | None
    dport: int | str | None
    protocol: str
    sampled_length: int | None
    src_scope: str
    dst_scope: str

class UiTrafficReplay(BaseModel):
    events: list[UiReplayEvent]
    sampled_event_count: int
    returned_event_count: int
    max_events: int
    truncated: bool
    sampled_flow_count: int
    total_flow_count: int
    represented_packet_count: int
    total_packet_count: int
    first_seen: float | None
    last_seen: float | None
    coverage: Literal["complete", "sampled", "unavailable"]

class UiTimelineEvent(BaseModel):
    timestamp: str
    time_observed: bool
    event_type: str
    description: str
    severity: str
    source_ip: str
    dest_ip: str
    iocs: list[str]

class UiJob(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    case_id: str
    name: str
    status: Literal["queued", "running", "done", "failed", "cancelled"]
    stage: str | None
    progress: int = Field(ge=0, le=100)
    completed_stages: int
    total_stages: int
    stage_progress: int
    stage_message: str | None
    submitted_at: str
    started_at: str | None
    finished_at: str | None
    error: str | None

class UiJobsResponse(BaseModel):
    jobs: list[UiJob]

class UiSettingsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    configured_providers: dict[str, bool]
    cfg_llm_endpoint: str
    cfg_llm_model: str
    cfg_llm_language: str
    cfg_llm_provider: str
    cfg_llm_context_window: int
    cfg_llm_unlimited_context: bool
    cfg_openai_model: str
    cfg_openai_base_url: str
    cfg_anthropic_model: str
    cfg_openai_auth_mode: str
    cfg_anthropic_auth_mode: str
    cfg_openai_subscription_model: str
    cfg_anthropic_subscription_model: str
    cfg_pyshark_limit: int
    cfg_osint_top_ips: int
    cfg_osint_cache_enabled: bool
    cfg_yara_rules_dir: str
    cfg_zeek_bin: str | None = None
    cfg_tshark_bin: str | None = None
    cfg_home_lat: float | None = None
    cfg_home_lon: float | None = None
    cfg_home_continent: str | None = None
    cfg_home_country: str | None = None
    cfg_home_city: str | None = None

class UiDashboard(BaseModel):
    model_config = ConfigDict(extra="forbid")
    risk: str
    packets: int
    flows: int
    alerts: int
    beacons: int
    yara_issues: int
    cert_issues: int
    protocols: list[UiProtocolRow]
    traffic: list[UiTrafficRow]
    top_talkers: list[UiTopTalkerRow]
    top_ips: list[UiNameValueRow]
    top_domains: list[UiNameValueRow]
    map_flows: list[UiMapFlowRow]
    evidence: list[UiEvidenceSummaryRow]
    evidence_total: int = 0  # normalize the current empty branch to zero
    packet_sizes: list[UiHistogramRow]
    inter_arrivals: list[UiHistogramRow]
    heatmap: list[int]
    sankey: UiSankey
    network: list[UiNetworkNode]
    attack_timeline: list[UiTimelineEvent]
    report: str
    stages: list[str]
    warnings: list[str]
    raw_flows: list[UiRawFlowRow]
    attack_mapping: dict[str, JsonValue]
    osint_rows: list[UiOsintRow]
    dns_analysis: dict[str, JsonValue]
    tls_analysis: dict[str, JsonValue]
    yara_results: dict[str, JsonValue]
    capture_summary: UiCaptureSummary
    protocol_distribution: list[UiProtocolDistributionRow]
    endpoint_ranking: list[UiEndpointRankingRow]
    traffic_replay: UiTrafficReplay
    home: UiHome

class UiBootstrapResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: str
    capture_count: int
    analysis_complete: bool
    active_case_id: str | None
    active_case_title: str | None
    active_analysis_id: str | None
    dashboard: UiDashboard
    cases: list[UiCaseSummary]
    jobs: list[UiJob]
    config: UiSettingsResponse
    system: UiSystemResponse

class UiEvidencePage(BaseModel):
    schema_version: Literal["1"]
    analysis_id: str
    snapshot_id: str
    items: list[EvidenceRecord | FlowRecord]
    returned_count: int
    total_matching: int
    next_cursor: str | None
    coverage: EvidenceCoverage
    warnings: list[str]
    untrusted_data: Literal[True]

class UiCaseDetail(BaseModel):
    id: str
    title: str
    description: str
    status: str
    severity: str
    created_at: str | None
    updated_at: str | None
    closed_at: str | None
    tags: list[str]
    analyses: list[UiAnalysisDetail]
    notes: list[UiNote]

class UiSubmitResponse(BaseModel):
    case_id: str
    jobs: list[UiSubmittedJob]  # {job_id, name}

class UiSettingsSaved(BaseModel):
    saved: Literal[True]
    cleared_keys: list[str] | None = None
    notice: str | None = None

class UiSettingsError(BaseModel):
    detail: str
    errors: list[UiFieldError]  # {field, message}
```

Complete the named supporting models with these wire fields (the models' field types follow the stated scalar/list/nullable shapes; timestamps stay strings to preserve the existing JSON):

| Model | Required fields |
| --- | --- |
| `UiCaseSummary`, `UiAnalysisListRow`, `UiNote` | Summary: `id,title,description,status,severity,tags,created_at,updated_at,analysis_count,ioc_count,note_count,analyses,notes`; analysis list row: `id,name,packet_count,flow_count,ioc_count,analyzed_at`; note: `id,content,created_at,updated_at`. `UiAnalysisDetail` mirrors `Analysis.to_dict()` plus the new nullable correlations/timeline fields; its `iocs` use the current `IOC.to_dict()` shape. |
| `UiSystem`, `UiTool`, `UiHome` | System: `healthy,tools,preserve_saved_data`; tool: `name,ready`; home: `lat,lon,city,country,continent`. |
| `UiCaptureSummary`, `UiTrafficReplay`, `UiReplayEvent` | Summary: `packet_count,flow_count,endpoint_count,parsed_traffic_bytes,parsed_packet_count,capture_file_bytes,first_seen,last_seen,duration_seconds,byte_coverage`; replay: `events,sampled_event_count,returned_event_count,max_events,truncated,sampled_flow_count,total_flow_count,represented_packet_count,total_packet_count,first_seen,last_seen,coverage`; event: `timestamp,offset_seconds,flow_id,src,dst,sport,dport,protocol,sampled_length,src_scope,dst_scope`. The timestamps here are epoch numbers or null. |
| `UiProtocolRow`, `UiTrafficRow`, `UiTopTalkerRow`, `UiNameValueRow`, `UiHistogramRow` | Respectively `{name,value,color}`, `{time,flows,ts}`, `{name,bytes}`, `{name,value}`, `{bucket,count}`. |
| `UiSankey`, `UiNetworkNode`, `UiMapFlowRow` | Sankey has `nodes:[{name,layer}]`, `links:[{source,target,value}]`; network node has `x,y,size,name,private`; map row has `ip,city,country,continent,coordinates,packets,byte_count,bytes,protocols,traffic_slices,status,color,assessed,assessment`. A traffic slice has `protocol,time,packets,bytes,ts`. |
| `UiEvidenceSummaryRow`, `UiRawFlowRow`, `UiOsintRow`, `UiProtocolDistributionRow`, `UiEndpointRankingRow` | Respectively `{value,hostname,type,context,status,source}`, `{first_seen,source,destination,protocol,packets,bytes}`, `{value,hostname,kind,verdict,organization,score}`, `{name,bytes,packets,flow_count,percent}`, `{ip,bytes,packets,flow_count,sent_bytes,received_bytes}`. |
| `UiTimelineEvent`, `EvidenceCoverage`, `EvidenceRecord`, `FlowRecord` | Timeline mirrors `TimelineEvent.to_dict()` (`timestamp,time_observed,event_type,description,severity,source_ip,dest_ip,iocs`). Coverage mirrors `EvidenceService.capture()` (`saved_evidence,packet_parse,packet_count,flow_count,sampled_packets,pipeline_stages,parser_limit,provenance`). Evidence rows carry `type`/`value`; flow rows can lack `type` and carry `src`/`dst`/`proto`. Validate page items against the requested `kind` and use a shape-checked union for the detail route; both retain `id,analysis_id,snapshot_id,source_artifact_sha256,investigate_url`. |

For the remaining small routes, define `UiIdResponse`, `UiNoteCreated`, `UiItemsResponse`, `UiGeoLocation`, `UiWhoisResponse`, `UiModelsResponse`, `UiSubscriptionStatus`, `UiAgentGrantsResponse`, and `UiAgentCreated` with the exact top-level members in the route table above. `UiAgentCreated.key` is response-only and excluded from any list model. Validate `UiSettingsResponse` against current defaults plus optional public controls; reject extra saved keys in the projection instead of echoing unknown config fields. The intentional empty-dashboard normalization adds `evidence_total: 0` to the server response, matching the SPA's existing `emptyDashboard` value.

Add typed success models for every JSON endpoint in the route table, including cases/notes/uploads/paths, geo/WHOIS, model discovery/subscription, agent grant list/create, evidence detail and settings error. Keep PDF/204 as non-JSON response types. Attach `response_model=` to FastAPI route decorators and **return model/dict values**, or explicitly call `model_validate` before constructing `JSONResponse`: returning a raw `JSONResponse` bypasses response-model validation. Do not type a huge detector body as unconstrained `Any`; use recursive `JsonValue` with a bounded projection. Preserve current wire keys and nullability. A settings model must project from `SENSITIVE_KEYS` and an explicit public allowlist, so future secrets cannot leak through a generic config dict. Error models must retain FastAPI `detail` and settings field errors.

Generate a deterministic `docs/api/ui-openapi.json` from `app.web.app:create_app().openapi()` in a script; snapshot test compares the checked-in file byte-for-byte after canonical sorting and verifies every `/api/ui` JSON success operation has a response schema and no secret properties. Add pinned `openapi-typescript`, `typescript`, `@types/react` and `@types/react-dom` dev dependencies to the existing frontend package lock, generate `prototype-friendly-ui/src/generated/ui-api.d.ts` from that snapshot, and check regeneration produces no diff. Add JSDoc `@typedef`/`@type` imports of generated operations/components and `// @ts-check` to the actual fetch boundary (`src/workbench.js`, `src/EvidenceExplorer.jsx`, `src/AgentsSettings.jsx`) plus data helpers used there. `tsconfig.contract.json` uses `allowJs`, `checkJs`, `noEmit`, `jsx: react-jsx`, DOM libs and a bounded include list; expand across `App.jsx` in later frontend work if existing unrelated errors prevent a small package. Add `npm run typecheck:ui` and run it in the CI `quick` frontend step after `npm ci`; preserve the required `test` status job name. A test must compare `GET /api/ui/jobs` and bootstrap jobs against the **same** `UiJob` model. Keep `GET /api/ui/settings` fast: it must not rebuild bootstrap or read the case DB.

### Layering guard

`tests/test_layering.py` is **absent in this checkout** (it is a Phase 0 deliverable). Extend its AST import graph after that file lands: contracts import neither adapters nor database; database imports contracts/models only, never `app.agents`, `app.web`, `app.api`, `app.ui`, or services; services do not import adapters; API/web/agent adapters may import services; no production code imports legacy UI from new service code. Include local imports inside functions, not only module imports, and report the offending path/symbol. Maintain a shrinking, named allowlist for `app/reports/pdf_generator.py -> app.ui.{charts,colors}` until Phase 3 and for any remaining `pipeline.runner -> analysis.visibility` edge during this package. Removing `repository -> agents.evidence` is a Phase 2 acceptance condition, not an allowlist entry. Do not tighten the rule before the replacement evidence store is merged.

## 3. Work packages and merge plan

Four packages can start from the same base after the `FinalizationInput`, blob codec and `DataPaths` interfaces above are frozen in a short integration note. A, B and D can implement in parallel; C can implement its service against those interfaces while A/B finish. Each package has **one writer** for its paths; cross-package fixes go through the owner until merge. File lists below cover Phase 2 implementation, not this design-only task.

| Package (one agent, few-hour target) | May edit; must not edit | Acceptance evidence |
| --- | --- | --- |
| **P2-A — contracts and stores** | Owns `app/contracts/{__init__,blobs,analysis,tls}.py`, `app/database/**`, `app/api/key_repository.py`, `app/pipeline/{osint_cache,rdns_cache,tls_certs}.py`, `app/agents/{evidence,registry}.py`, `app/utils/config_manager.py`, and the TLS consumers `app/analysis/{correlation,narrator}.py`, `app/threat_intel/attack_mapping.py`. Owns `tests/test_blob_contracts.py`, `tests/test_db_migrations.py`, `tests/test_jobs_schema.py`, `tests/test_case_management.py`, `tests/test_evidence_store.py` and `tests/test_layering.py` after Phase 0 lands. Must not edit `app/contracts/ui.py`, `app/api/queue.py`, `app/agents/{submission,spool}.py`, `app/web/**`, frontend or CI. | Fresh and legacy DB (including partial old schema) open with correct `user_version`; simultaneous migrators; rollback/retry after injected DDL failure; mixed old/new gzip/raw blobs; future version rejects; immutable evidence IDs and cancellation trigger survive; production-shaped `Analysis` with `CorrelationResult`/`TimelineEvent` blobs round-trips. `_get_conn`/`_db_path` and agent auth/retry tests pass. |
| **P2-B — settings and paths** | Owns `app/services/{settings,paths}.py`, `app/config.py`, `app/api/{settings,app,deps,gc}.py`, `app/api/routers/pcaps.py`, `app/pipeline/{runner,yara_scan}.py`, `app/agents/provenance.py`, `app/llm/{subscription_cli,subscription_bridge}.py`, `app/ui/{upload,config_ui,api_keys_tab}.py`; owns `tests/test_run_settings.py`, `tests/test_data_paths.py`, `tests/test_pipeline_runner.py`, `tests/api/test_gc.py`. Must not edit queue, spool, case-report router, database, web, frontend or CI. | Explicit false/0 preserved; legacy/web/API/agent option fixtures yield declared effective settings; offline case policy cannot be widened; key-origin mismatch withholds secret; `run_profile` stable and secret-free; all owned data paths use `DataPaths`; custom data-root with old DB fails visibly; protected bridge-token location and CLI override stay compatible; per-run directories remain isolated. |
| **P2-C — finalization and job execution** | Owns `app/services/analysis.py`, `app/api/queue.py`, `app/agents/{submission,spool,worker}.py`, `app/pipeline/ja3.py`, `app/ui/{cases_tab,background_analysis}.py`, `app/main.py`, `app/api/routers/cases.py`; owns `tests/test_finalize_analysis.py`, `tests/test_ja3_persistence.py`, `tests/api/{test_queue,test_job_recovery,test_report_cache_freshness}.py`, `tests/test_case_restore.py`, `tests/test_agent_reliability.py`, `tests/test_pdf_integration.py`. Must not edit contracts, stores, `app/web/**`, frontend or CI. | The four constructors reduce to calls to one service; agent/workbench/legacy saved `Analysis` objects agree on beacon, mapping, metrics, correlations/timeline, full JA3 rows/summary and PDF content using production-shaped flow, detector and `ssl.log` fixtures. Delete the Zeek run dir after save, then restore single/batch cases and regenerate a report; the JA3 rows, summary and LLM context must match pre-prune values. Old rows without JA3 report unavailable rather than clean; over-bound agent output fails without saving partial evidence. Report-only job preserves evidence/snapshot and updates PDF freshness; cancellation race cannot save agent analysis; `kind` routes/recovery do not inspect options; forkserver/spawn is used on creation and rebuild with a picklable worker; `make test-pdf` and focused job tests pass. |
| **P2-D — UI wire contract** | Owns `app/contracts/ui.py`, `app/web/**`, `prototype-friendly-ui/{src/**,tests/**,scripts/**,package.json,package-lock.json,tsconfig.contract.json}`, `docs/api/ui-openapi.json`, `scripts/export_ui_openapi.py`, `.github/workflows/ci.yml`; owns `tests/test_ui_openapi.py`, `tests/test_web_{app,state,settings}.py` and frontend contract tests. Must not edit other `app/contracts/` modules, services, database, queue/spool, Integrations API routes or legacy UI. Import shared types from A. | Every `/api/ui` JSON endpoint validates its actual production response; generated `.d.ts`/OpenAPI snapshot are deterministic; `tsc --checkJs --noEmit` checks the named fetch consumers; no secret key in schema or payload; bootstrap/jobs parity and evidence pagination/export tests pass; `npm run build && npm run test:ui && npm run typecheck:ui` pass. |

Integration order: **A → B → C → D**. A and B have disjoint writers and may be merged in either order; C needs both interfaces and the migrated `Analysis`/`Job` fields; D's model wiring can start earlier but regenerate the OpenAPI snapshot after C's workbench-visible timeline is merged. After each merge, the main integrator runs targeted tests, then the full `make verify` and Docker canonical gate required by `AGENTS.md` for implementation. Run Phase 1's offline/retention acceptance before declaring Phase 2 complete.

Conflict risks: Phase 0 may create `tests/test_layering.py` and alter queue/UI/settings; Phase 1 will modify egress, upload paths, parser environment, deadlines and retention in B/C/D-owned files. Rebase those phases first and preserve their tests. A's `app/database/repository.py` split and C's finalizer must agree on `save_analysis`/snapshot transaction ownership and the `Ja3Evidence` shape in A's contract; A must expose raw saved-value origins from `ConfigManager` for B's resolver; B's `DataPaths` and C/D path callers must agree on precedence and ensure run-dir pruning only occurs after C has materialized derived JA3. C's persisted timeline changes D's bootstrap model and OpenAPI snapshot. Do not have package owners independently regenerate the same generated file. The `app/api/routers/cases.py` PDF route belongs to C even though it also computes report path; C must use B's path helper there. `app/web/app.py` belongs to D even though it submits runs; D must call B's settings/path helper rather than duplicate it. C owns `app/agents/submission.py` to update direct SQL `jobs.kind` and effective settings; its dispatch/collect tests must cover those writes against A's new schema.

## 4. Risks, stop conditions and corrections

1. **Historical SQLite layout and concurrent startup.** `PRAGMA user_version` is 0 today; `CaseRepository._init_schema`, `KeyRepository._init_schema`, agent registry and evidence service create tables independently. A naive `CREATE TABLE IF NOT EXISTS` does not add old columns, and `executescript`/parallel boot can leave a half migration. Snapshot the DB and WAL/SHM together, run `PRAGMA integrity_check`, test migration on a copy, and verify row counts/IDs, `jobs.kind`, IOC and evidence snapshot hashes afterward. Stop startup on future version, malformed legacy job options, divergent DB roots or failed migration. Do not delete/recreate user DBs; only disposable caches currently have that recovery policy.
2. **Behavior drift in finalization.** Running correlation/timeline without an LLM may surface more findings; re-running mapping after YARA may change technique totals. Make the change intentional and compare worker, agent and legacy production-shape fixtures. Preserve empty-versus-unavailable coverage. PDF cache is case-level and keyed by latest analysis time/report rewrite; adding correlations/timeline after a prior render needs a freshness stamp or cache-key revision, or old PDFs will persist.
3. **Patch targets and facade semantics.** Literal `patch("app....")` targets in `tests/` include `app.pipeline.pyshark_pass.find_bin`, `app.pipeline.osint._get_session/_get_cache`, `app.ui.cases_tab._restore_analysis_to_session` and `.st.rerun`, `app.ui.config_ui.fetch_models`, `app.utils.common.find_bin`, `app.llm.client.OpenAI`, `app.llm.subscription.generate/status`, `app.utils.network_utils.socket.gethostbyaddr/resolve_ip`. Additional `monkeypatch.setattr` sites depend on `app.api.queue.{_load_osint_keys,_load_llm_settings,osint_enrich,bulk_resolve_ips,ProcessPoolExecutor}`, `app.pipeline.runner` stage functions, `app.web.app.{get_repo,get_config_manager,build_workbench_state,_discover_llm_models}`, `app.web.state.get_config_manager`, `CaseRepository.save_analysis`, and `repo._get_conn`. Keep a wrapper or inject the dependency at those lookup sites until tests move deliberately; a mere re-export is insufficient when the callee looks up the symbol in its new module. `tests/api/test_job_recovery.py` substitutes fake `ProcessPoolExecutor` constructors—update fakes for `mp_context` and assert both initial/rebuild paths.
4. **Blob and snapshot compatibility.** A universal nested envelope would break `AGENT_JOB_SQL`, result consumers, grant-list reads and snapshot hashes. Use the stated flat exceptions, pure read upgrades and immutable snapshot preservation. Set bounds before gzip expansion to avoid memory exhaustion on corrupt historical rows. Never interpret missing historical correlation as a clean negative finding. Keep JSON serialization strict after Phase 0's non-finite scrub.
5. **Settings and path cutover.** `ConfigManager.load` defaults mask env values; changing precedence affects real deployments. Record effective settings in provenance and compare with current web/API/legacy fixtures. `PCAP_HUNTER_API_DB_PATH` currently points both case and key repositories to one file; a new path resolver must preserve that mode. Keep established upload/report/spool env overrides and make old upload, carve and report directories discoverable until a documented migration is complete; moving just the DB can leave saved cases pointing at missing files. The Phase 1 offline policy must remain authoritative even if an old job options blob asks for OSINT.
6. **Multiprocessing/platform behavior.** Forkserver is available on supported POSIX runtime but not every host; spawn fallback must work without inherited globals and with native libraries imported in children. Both web and API still own pools; no claim of a global capacity limit. Verify job CAS, heartbeat and crash recovery with real process smoke in the canonical image after code lands, beyond mocked unit tests.
7. **UI schema drift and accidental data disclosure.** The current bootstrap has an empty-state/mature-state shape difference and returns nested detector dictionaries; hard `extra="forbid"` models must model both honestly. Pydantic `response_model` does not validate an already-built `JSONResponse`. Assert live response validation and secret absence, not just OpenAPI text. The full TypeScript rewrite and a blanket `checkJs` across `App.jsx` are outside this bounded Phase 2 package; grow the checked surface after the actual fetch boundary is covered.
8. **Plan correction: SQL ownership.** Moving only the TLS helper does not enforce the proposed downward dependency rule. The repository currently imports `app.agents.evidence` in `save_analysis`/delete paths, and PDF imports legacy UI charts/colors. Move evidence storage into database now; carry the PDF edge as a named Phase 3 exception. `tests/test_layering.py` is not yet present here, so its evolution depends on the Phase 0 merge.
9. **Zeek pruning versus derived JA3.** Current reopen and report-only generation re-read `ssl.log`, while agent output has no log path at all. Saving only JA3 hashes or the bounded Zeek display table loses source/destination, TLS client and malware lookup rows. Persist full derived rows and the summary before cleanup; accept an explicit unavailable state for historical rows whose raw logs are already gone. The agent's 32 MiB result cap can reject a very large complete JA3 payload; never label a truncated set complete. Run the prune-then-restore/report tests before enabling Phase 1 retention for successful saved analyses.

This design intentionally retains SQLite, both HTTP trust boundaries, the current queue durability/CAS model, and the legacy UI until its scheduled retirement. Those choices follow the reviewed plan and the current code; the proposed interfaces, package estimates and migration rollout are **INFERRED** engineering decisions to validate during implementation.
