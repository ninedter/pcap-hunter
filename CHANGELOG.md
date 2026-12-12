# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Changed

- **Dependency updates.** The web bundle now builds on Node 24 LTS (was 22), with a newer `wolfi-base` digest. openai 3.68.0 (was 2.54.0): the SDK's default HTTP client is now HTTPX2, and report generation still passes its own egress-checked `httpx` client, which 3.x accepts. Web: React 19.3.1, vitest 5.1.2, Playwright 1.65.2 and other minor updates. Build and test tools: uv 0.13.13, mypy 2.4.1. Held back: recharts stays on 3.10 (3.11.3 failed the Top talkers test that shortens a long IPv6 label at phone width), python-dateutil stays below 3 (4.0 broke pandas 2.3.3 time-zone conversions in testing) and TypeScript stays on 5.9 (`openapi-typescript` 7 requires TypeScript 5). Dependabot now skips those versions and Node major updates.

### Removed

- Removed the GitHub CI and release workflows and the prebuilt-image guides. Build and run PCAP Hunter locally with `make docker-up`.

### Fixed

- **Release digest push.** Before removal, the release workflow stopped importing the GitHub Actions cache during digest pushes.
- Process map: a selection inside a collapsed branch is marked on its nearest shown node; clicking one half of a split link selection narrows it to that link; reopening a node whose remembered sub-branches would pass the 600-node cap opens one level and says so; cap notices are worked out again when new data or a socket log changes the map; each tab keeps at most 20 capture-pair views, evicting the least recently used; and at phone width the zoom controls and attribution sit in bands clear of the nodes, with a "Jump to machine" button for each machine.
- Local `make docker-up`, `make docker-verify` and `docker compose build` failed on arm64 hosts (Apple Silicon) in 3.2.0 with `container arch aarch64 does not match x86_64`. `WOLFI_APK_ARCH` now defaults to BuildKit's `TARGETARCH` (`amd64` → `x86_64`, `arm64` → `aarch64`, anything else fails). An explicit value still has to match the container's arch.

### Security

- Docker build hardening for the Wolfi snapshot (follow-up to the 3.2.0 review). A missing package list, or one with no packages once comments and whitespace are removed, now stops its build stage; before, `apk add` ran with no packages and succeeded. A list line with spaces or shell characters, or one that does not start with a letter or digit (such as `--no-network`, which apk would read as an option), is rejected, and every `apk add` and `apk fetch` ends its options with `--` before the package list. The snapshot helper scripts and package lists no longer ship in the runtime image. Later stages mount them read-only from the bootstrap stage, and `verify_runtime.py` fails if the image holds them.
- `verify_runtime.py` no longer skips the Wolfi snapshot check when the resolved package list is missing. Every image must carry the list, the captured index id and a new build-pin marker (`/usr/share/pcap-hunter/wolfi-build-pin`). Passing `--wolfi-pin` rejects an unpinned or differently pinned image. `require-evidence` also checks on the host that the verifier's output names that pin. Unpinned local builds still verify.

### Documentation

- **Process features in the READMEs and workbench manuals.** The visual tour adds six images, 18–23 (Process connections at the default view and drilled down to a PID, Findings → By process, Raw data supporting frames, the Packet lineage process candidates and Reports → Full report), taken in normal view from a new synthetic endpoint pair (`tests/fixtures/docs-workstation.pcapng` and `docs-server.pcapng`, written by `_make_docs_process_pair.py`). **Capture-host processes** now covers how to record such a capture, the TShark 5.0 requirement for native process records, sole, shared and uncertain candidates and the comparison limits, and the screenshot procedure covers the new pair. The README's opening note names images 18–23 as the exception to privacy view. The Traditional Chinese README (`docs/zh-TW/README.md`) mirrors these changes, and both workbench manuals (`docs/en/workbench-manual.md` and `docs/zh-TW/workbench-manual.md`) gain the same images and the TShark 5.0 note. The 3.2.0 entry now records that the image ships TShark 5.0.0.

## [3.2.0] - 2026-12-11

### Upgrade Notes

- **Run one broker version at a time.** Stop the old `pcap-hunter-jobs` and `pcap-hunter-api` services before starting the new ones. `docker compose up -d` already does this when it recreates them. A newer broker completes an agent job that an older broker already saved, without a second evidence snapshot. An older broker that saves a result after a newer one failed the job would leave a saved analysis beside a failed job, and new code can't prevent that.
- Historical captures whose only risk evidence was an OSINT provider verdict now show LOW. The Findings summary points to Threat intel, where the saved provider verdict remains available.

- Process-map layouts now survive reloads within the same browser tab. The workbench clears layouts saved by earlier releases from persistent browser storage so endpoint names, ports and addresses are removed when the tab session ends.

- **Offline egress is now the default.** New analyses default to `offline` (no rDNS, no OSINT lookups, no cloud LLM calls; local LM Studio endpoints remain allowed). The workbench shows an upgrade notice when `cfg_egress_policy` has not been explicitly saved **and** the saved config contains an OSINT key (`cfg_otx_key`, `cfg_vt_key`, `cfg_abuseipdb_key`, `cfg_greynoise_key`, `cfg_shodan_key`), `cfg_openai_cloud_key` (OpenAI cloud), `cfg_anthropic_key` (Anthropic), or cloud subscription auth mode (`openai`/`anthropic` set to `subscription`). Saving any `cfg_egress_policy` suppresses the notice; only `cfg_openai_key` (the legacy LM Studio key, still allowed under `offline`) is excluded from the trigger (and keys supplied only via environment variables rather than saved config do not trigger this saved-config notice).
- **New `pcap-hunter-config-keys` Docker volume.** The random key that encrypts saved UI/API credentials now lives in its own named volume separate from `pcap-hunter-home`. On first start after upgrading, PCAP Hunter copies the existing key, verifies it can decrypt saved credentials, and removes the old copy. Before backing up or restoring, suspend submissions and keep the API broker and agent launcher running until queued and running agent jobs reach a terminal state. Then stop the UI, API, agent launcher, and other writers. Let `pcap-hunter-jobs` drain and stop. Keep `pcap-hunter-home` and `pcap-hunter-config-keys` together with the data bind backup. Restore them before restarting services.
- **Parser containers and new staging volumes.** Workbench and Integrations API capture analyses now default to one network-disabled Docker container per capture. Keep the Docker socket on the trusted `pcap-hunter-jobs` service and the separate agent launcher. The UI, API and parsers have no socket. The jobs service uses disk-backed `pcap-hunter-job-input-staging` for active capture snapshots and bounded tmpfs `pcap-hunter-job-staging` for parser results. Allocate disk space for one staged copy per active capture. The staging volumes are temporary. Use Docker Engine API 1.47 or newer with default seccomp. Compose requires `DOCKER_GID`, the socket’s group, and no longer falls back to the root group when it is unset. `make docker-up` looks it up; `make docker-down` doesn't need it. Export it before running `docker compose` directly (`0` on Docker Desktop). The explicit `PCAP_HUNTER_CAPTURE_EXECUTION=in-process` option is for socket-free host development.
- **Linux `./data` bind-mount ownership.** The container runs as unprivileged `uid 1000` (`gid 1000`). On Linux hosts, ensure `./data` (or `PCAP_HUNTER_DATA_BIND`) exists and is writable by `uid 1000` before starting Compose — if your host UID differs from `1000`, run a privileged ownership change such as `mkdir -p ./data && sudo chown -R 1000:1000 ./data` (or grant equivalent write access on that bind path).
- **Database, blob, and OSINT redaction migrations are automatic — back up `./data` first.** SQLite schema migrations now run automatically via `PRAGMA user_version` (verified against historical v2.0.0 and v3.1.0 schemas), persisted JSON blobs carry version envelopes, and legacy stored OSINT blobs are scrubbed for redaction on upgrade. Back up `./data` before upgrading so rollback remains possible.
- **Case database schema version 9.** Automatic SQLite migrations advance the case database to schema version 9, adding per-attempt `jobs.stage_outcomes` alongside earlier schema updates (including the short-lived table for isolated supporting-export results). Builds that only support an older schema (including v8) refuse a v9 database (`UnsupportedSchemaVersion`), so an image-only rollback requires the pre-upgrade `./data` backup.
- **Removed runtime dependencies & optional legacy Streamlit extra.** Removed matplotlib, PyShark, Scapy, ujson and tqdm from runtime. PDF charts use inline SVG, which removes Kaleido and Chrome from the image. Packet parsing invokes TShark directly. The legacy Streamlit UI (`make run`, `app/main.py` + `app/ui/`) moved out of `requirements-runtime.txt` and the Docker image into the optional `legacy` extra (`requirements-legacy.txt`, `pip install -e '.[legacy]'`). Core PDF chart/color modules now live in `app/reports/` (`charts.py`, `colors.py`) and no longer require Streamlit.
- **API & configuration behavior changes.**
  - Omitting `pyshark_packet_limit` now applies the documented 200,000-packet default (previously uncapped); pass `0` for unlimited parsing.
  - Separate retention windows replace the single 7-day assumption: `PCAP_HUNTER_CASE_TTL_DAYS=0` (forever), `PCAP_HUNTER_CAPTURE_TTL_DAYS=7`, and `PCAP_HUNTER_CARVED_TTL_DAYS=30`. Existing `PCAP_HUNTER_API_PCAP_TTL_DAYS` and `PCAP_HUNTER_API_ARTIFACT_TTL_DAYS` remain fallbacks when the new variables are unset.
  - Unparseable key `expires_at` values now return HTTP `422` instead of `400` (error code `invalid_expires_at` unchanged).
  - The v3 settings API rejects `cfg_zeek_bin` and `cfg_tshark_bin` with HTTP 422 (parser binaries are discovered by the runtime; the legacy Streamlit UI still supports them).

### Security & Isolation

- **Egress policy & parser boundary.** Added `offline` (default), `intel-only`, and `full` egress policies with per-run provenance receipts, no-redirect/no-proxy LLM HTTP clients, parser environment allowlisting and rlimit enforcement, `tshark -n`, and `ZEEK_DNS_FAKE=1`.
- **Ordinary capture isolation.** Start a disposable network-disabled parser with a read-only capture snapshot and a bounded results volume. Validate transferred detector and carved outputs before persistence. Record the input SHA-256 and size, any staged YARA rule hash, and `capture_metrics.egress.capture_execution`. Fail closed when the parser cannot start. Reconcile abandoned containers and stage directories by deployment and attempt.
- **Operator egress guards.** WHOIS/RDAP, legacy OSINT provider tests and model probes require `intel-only` or higher. Cloud model discovery and subscription checks require `full`. Operator actions use the saved policy with a deployment-default fallback. Offline synthesis can use an allowed local endpoint.
- **Optional UI launch token.** Set `PCAP_HUNTER_UI_AUTH=token` (or a chosen `PCAP_HUNTER_UI_TOKEN`) on shared/jump hosts and recreate `pcap-hunter-ui` with `docker compose up -d pcap-hunter-ui` (`docker compose restart` keeps the old environment) to require a reusable `/?token=...` launch URL exchanged for an `HttpOnly`, `SameSite=Strict` cookie guarding `/api/ui/*`. Exchanging the token does not consume it; generated tokens rotate on container restart/recreation, while `PCAP_HUNTER_UI_TOKEN` rotates when changed and recreated (the session cookie secret rotates on every restart).
- **Launch link keeps its other parameters.** Signing in with `/?token=...` redirects to the workbench with `privacy=1` and every other non-token parameter as sent, and drops each `token` parameter in any capitalisation or percent-encoding. The access log records the sign-in request without its query. The redirected request carries no token, so it is logged with its query as sent: a second credential (an API key, for example) on a launch link reaches the access log on that hop, so do not put one there.
- **OSINT redaction & output hardening.** Added write-side and migration-time redaction for stored OSINT data, defanged links in reports/exports, strict CSP headers forbidding framing and remote loads, `[image omitted]` report image stripping, STIX backslash/quote escaping, and base-URL host-change key clearing.
- **Hardened LLM & API boundaries.** Environment-supplied LLM keys (`OPENAI_API_KEY`, `LMSTUDIO_API_KEY`) are withheld with `llm_env_key_withheld_base_url_changed` if the saved base URL points to a different host; bare integer, hex, and IPv4-mapped IPv6 LLM hosts are rejected; API key `expires_at` is bounded to 1971–8999 (422 otherwise) and unreadable expiries fail closed as expired.
- **Agent isolation & audit hardening.** Agent ingest receipts are built from broker-held facts (untrusted parser metadata is quarantined under `parser_asserted`, schema version `"2"`), agent auditing fails closed with HTTP 503 `agent_audit_unavailable`, running agent jobs hide parser-reported stages, failed parser containers are not retried after start, and `_agent_id` selection uses parsed options rather than filename matching.
- **API lockout & error hygiene.** Unhandled workbench errors return JSON 500 with security headers intact, and the API-key lockout warning points to the supported `PCAP_HUNTER_API_KEY` + `POST /api/v1/admin/keys` recovery flow.
- **Privacy-view withholding & identifier redaction.** In `?privacy=1` mode, the workbench hides the Full report and PDF, withholds AI narratives and claim statements, disables Markdown and PDF report downloads, replaces ATT&CK analyst notes with `[NOTE REDACTED]` and YARA rule metadata with `[RULE METADATA REDACTED]`, places map markers on fixed per-continent points without a home anchor, and redacts known IDs and complete literal file hashes across saved evidence and exports (Base64, space-separated or partial digests and short IDs inside alphanumeric words stay visible).

### Reliability, Retention & Uploads

- **Direct-streaming uploads, drag-and-drop & server-driven limits.** Added drag-and-drop capture upload with client-side checks and a shared streaming multipart parser for the workbench (`POST /api/ui/uploads`) and Integrations API (`POST /api/v1/pcaps`) that writes request chunks directly into destination `.pcap`/`.pcapng` files under `./data/api_uploads` by default (`/app/data/api_uploads` in Compose, overridable with `PCAP_HUNTER_API_UPLOADS_DIR`), enforces magic-byte validation and server-advertised limits (default 2 GiB/file via `PCAP_HUNTER_API_MAX_PCAP_BYTES`, 50 files, 5 GiB/batch), and rolls back created files and the provisional case on failure. For `POST /api/v1/agent/captures`, Starlette parses the multipart request first, keeping small uploads in memory and spooling larger ones to `TMPDIR` (`/app/upload-tmp` in Compose). The subsequent copy to the upload directory is limited to the smaller of `PCAP_HUNTER_API_MAX_PCAP_BYTES` and 100 MiB. The earlier spool can exceed that limit.
- **Run-queue failure & cancellation visibility.** Workbench run-queue rows now surface failed and cancelled jobs alongside active and completed runs.
- **Run-queue skipped stage state & per-attempt outcomes.** Each job records per-attempt stage outcomes in `jobs.stage_outcomes` (schema version 9) and returns `stages` and `skip_reasons` on `GET /api/ui/jobs`. The workbench Run queue never ticks a queued job, and ticks a finished job's stage only when the run recorded it as run. For a running, failed or cancelled job, the stage a running job is still inside (below 100%) shows as in progress, even with a recorded skip or a reason. Otherwise a recorded outcome or a proven skip reason decides, and a stage with neither keeps the completion counter's tick, unless the worker's own message for it says it was skipped. Skipped stages are marked as skipped with their reason.
- **Job deadlines & bounded stages.** Added `JOB_DEADLINE_SECONDS` (default 1800 s), validated parser-checkpoint recovery with `job_deadline` for partial results, and deterministic deadline tests. Also bounded packet parsing (900 s timeout keeping partial flows), HTTP carving (file/byte caps, SHA256 deduplication, wrapped non-executable `.carved.gz` mode `0600`), YARA scan time budget, and rDNS top-N lookups + timeout circuit breaker.
- **Split retention windows.** API hourly GC (scheduled only by `pcap-hunter-api`; UI-only deployments have no hourly sweep of old uploads, cached PDFs, or finished jobs) and pipeline per-run pruning now use separate TTLs for saved cases (`0` = forever), raw captures (7 days), carved files (30 days), and local Zeek run directories (7 days, pruned by the next in-process Zeek run). `PCAP_HUNTER_PRESERVE_SAVED_DATA=1` guards saved-case expiry in API GC. Isolated jobs discard full Zeek logs at completion and retain bounded samples and derived evidence in SQLite.
- **Offline SVG charts in PDFs.** The PDF generator embeds SVG charts directly and shows an omission notice if a chart cannot be rendered. PDF export no longer requires Kaleido or a browser binary.
- **OSINT resilience.** Added bounded retries with exponential backoff honoring `Retry-After` on `429`/`5xx`, per-provider circuit breaking, 100-domain cap (DNS-flagged domains first), and IPv6 enrichment.
- **Shared jobs service and durable queue.** Workbench and Integrations API jobs are queued in SQLite and run in the same jobs service in Compose. The service adopts eligible older queued jobs, reclaims expired leases, and preserves terminal job states. Agent jobs still use the separate offline launcher.

### Architecture, Data Contracts & Storage

- **Typed contracts & UI OpenAPI codegen.** Introduced `app/contracts/` for versioned persistence blobs (`schema_version`), analysis/TLS contracts, and strict Pydantic UI response models (`app/contracts/ui.py`), backed by a deterministic OpenAPI snapshot (`docs/api/ui-openapi.json`), generated TypeScript types (`web/src/generated/ui-api.d.ts`), and `npm run typecheck:ui`.
- **Modular SQLite stores & versioned migrations.** Split persistence into dedicated Case, Analysis, Job, and Evidence stores over a shared `connect_sqlite` helper with `PRAGMA user_version` migrations tested against historical v2.0.0 and v3.1.0 schemas, lazy job-result loading, and bounded disposable blobs with corrupt-gzip recovery.
- **Unified services & single finalization path.** Consolidated `finalize_analysis`, `RunSettings.resolve` / `run_profile` and `DataPaths` under `app/services/`. A shared `JobKind` distinguishes analysis, report and agent jobs. Workbench, API, agent and legacy saves use the analysis finalizer.
- **Persisted JA3 evidence, correlations, and timelines.** JA3/JA3S session evidence, indicator correlations, and attack timelines are persisted in SQLite so reopened cases and refreshed reports remain complete after Zeek `ssl.log` directories expire.
- **Faster reads and writes.** Precompute dashboard summaries at save time, compress large bootstrap responses, and use lightweight `GET /api/ui/jobs` polling. Build evidence snapshots before the write transaction and insert rows in batches. IOC JSON feeds use keyset pagination and continue accepting deprecated numeric offsets.

### Detection, Analysis & Evidence

- **LLM subscription authentication.** OpenAI and Anthropic support an **Authentication** choice between *API key* (default) and *Subscription* (via signed-in `codex` or `claude` CLI, using `make subscription-bridge` on `127.0.0.1:28765` from Docker). PCAP Hunter never reads or stores subscription credentials.
- **Expanded Zeek detectors & `files.log` hash IOC export.** Collects `files.log`, `notice.log`, `weird.log`, and `x509.log` alongside core logs, adding dedicated `notice.log` alerts (`app/pipeline/zeek_notice.py`), `http.log` anomaly detection (`app/pipeline/http_analysis.py`), correlation signals, and `files.log` MD5/SHA1/SHA256 file-hash extraction (`app/pipeline/zeek_files.py`) exported as IOCs alongside carved HTTP payload hashes (`app/utils/ioc_export.py`).
- **Detector registry and dispositions.** Versioned findings store the detector and profile hash. The YAML detection profile controls supported thresholds. Analysts can mark detector findings benign with scoped, optionally expiring suppressions and an audit trail.
- **Packet lineage and scoped exports.** Preserve available Zeek connection UIDs and packet ranges, offer copy-ready display filters, and export bounded supporting captures with a provenance manifest. Exports verify source identity against a private capture snapshot.
- **Evidence-cited reports.** Validate structured model output and resolve citations against saved evidence. The report records fallback and insufficient-evidence outcomes.
- **Connection-level beacon & web C2 detection.** Beaconing scores both flow-level and connection-level check-ins (`aggregation`, `connections`), and the HTTP(S) port 80/443 multiplier increased from 0.3 / 0.15 to 0.8 so periodic web C2 is no longer suppressed (expect more benign keep-alives to review).
- **Refined DNS, exfiltration, and ATT&CK scoring.** DGA scoring uses pronounceability, digit mixing, and length-normalized entropy; DNS tunneling/grouping respects multi-part public suffixes (`co.uk`, `com.tw`); fast flux counts only newly introduced IPs; DNS query rates are measured over at least a five-second floor; exfiltration is directional with both orientations checked; C2-suspect ports require sustained use for ATT&CK mapping; DNS/TLS analyzers read up to 200,000 Zeek rows while keeping display copies at 2,000 rows. Periodic HTTPS remains a possible benign signal. Flow-asymmetry scoring retains high-volume backup alerts that analysts can suppress with an audit trail.
- **Honest partial-coverage reporting.** Added `pyshark_timeout`, `pyshark_lines_skipped`, `zeek_rows_capped`, `zeek_bad_lines`, per-log Zeek row accounting, and OSINT `limits` / `provider_health` / `warnings`, plus verdict derivation and real totals in Workbench Findings.
- **Known-answer corpus & benchmark harness.** Added a known-answer detection corpus and ratchet (`tests/corpus/`), a committed synthetic E2E fixture (`tests/fixtures/e2e_small.pcap`, with real-capture override via `PCAP_HUNTER_E2E_PCAP`), and a seeded benchmark harness with detection digest (`scripts/bench_pipeline.py`).
- **Instrumented and reduced capture reads.** Persist versioned stage timings, CPU, RSS, byte counts and partial flags under `capture_metrics.perf`. The benchmark uses these measurements and checks detection-digest parity. TLS uses Zeek certificate evidence first. Deep TLS extraction and HTTP carving share a TShark read when both need it.
- **Traffic heatmap labels from the sampled window.** Heatmap times are measured over the window the sampled packets cover: each row is labelled with its time span, and hovering over a cell shows that cell's span. A note under the chart says when the sampled window is shorter than the capture. Analyses saved before the span was recorded keep their chart: the span is rebuilt from their saved samples when it can be, and only otherwise do they show neutral bucket labels.
- **Attack timeline time axis.** The Attack timeline plots observations on an axis that starts at the capture start and covers the capture window, or the events when they run later or no window is known. Its unit follows the span: seconds under 2 minutes, minutes under 2 hours, hours under 48 hours, then days. Tooltips on the hours and days axes show at most two decimals.
- **Capture-host processes.** Packet lineage shows recorded capture-host process candidates for retained PCAPNG frames, marking each as sole, shared or uncertain, and frames without a retained annotation show none. Map destination details summarize those observations. Findings can be filtered by process instance, and Visualizations → Process connections compares two endpoint captures in one case on a draggable machine → process → IP → port → PID map. Source sockets are read through VLAN tags, PPPoE and Linux cooked captures. The image now ships TShark 5.0.0, which reads native PCAPNG process records (3.1.0 shipped 4.6.9). A host install needs TShark 5.0 or later for them.
- **Reorganized workbench & in-app report.** Sidebar sections open linkable sub-pages. The Dashboard leads with the map and a traffic summary, Investigate pairs the evidence inventory with an indicator drill-down, and Reports → Full report renders the PDF's sections as sandboxed HTML. Reports can be written in Traditional Chinese.

### Documentation, Packaging & CI

- **OpenAPI-generated Integrations API docs.** Added `scripts/export_api_openapi.py` to generate `docs/api/openapi.json` and the marked endpoint/schema reference in `docs/API.md`, guarded by drift tests (`tests/test_api_openapi.py`).
- **Bilingual v3 manuals & prebuilt image guides.** Added `docs/en/workbench-manual.md`, `docs/zh-TW/workbench-manual.md`, `docs/install-prebuilt-image.md`, and `docs/zh-TW/install-prebuilt-image.md`; refreshed EN and Traditional Chinese READMEs and legacy manuals; added `scripts/check_doc_links.py` and `tests/test_doc_links.py` to catch broken relative links and anchors.
- **Prebuilt GHCR multi-arch release pipeline.** Added a release workflow publishing signed `linux/amd64` and `linux/arm64` images to GHCR with SLSA provenance, CycloneDX SBOM attestations, and serialized tag/alias promotion.
- **Python CLI and web project layout.** Package metadata and the `pcap-hunter` CLI use the shared application version. The CLI supports `web`, `api`, `agent-supervisor` and socket-free offline `analyze`. The frontend moved to `web/`, split into features, lazy-loads heavy views and includes keyboard and reduced-motion improvements. The Sites hand-off remains available.
- **Lint and test coverage.** Expanded Ruff checks and added scoped mypy (`app/pipeline`, `app/api`) to `make lint` and CI. `make verify` runs the full Python suite with a 66% coverage floor. Added Vitest and Testing Library flows, browser smokes with Playwright and axe, and shared native acceptance for CI and release builds.
- **Faster CI & lock tooling.** Added the fast `quick` CI job (Ruff including `scripts/`, `make lock-check`, release workflow tests, doc link & rendered API-doc checks, frontend build/tests/typecheck), `make run-web` / `make web-build`, `make lock` / `make lock-check`, full-core Zeek builds, twice-weekly `main` rescans, and grouped weekly Dependabot updates. The required `test` check combines `quick` and `python-fast`. Native build and scan evidence and browser smokes run separately.
- **API error codes & timestamp validation.** Added IOC feed validation errors `invalid_since` and `invalid_cursor` (422) and agent job codes `agent_job_deadline_exceeded` and `agent_launcher_failed`; key `expires_at` and feed `since` accept trailing `Z` or UTC offsets, an unparseable `expires_at` now returns HTTP `422` instead of `400` (`invalid_expires_at` unchanged), and STIX timestamps emit UTC `Z`.

### Fixed

- **Saved evidence parity.** Persisted agent beacon rows and cross-surface correlation and timeline data for workbench and PDF views. Case deletion now attempts to remove numbered workbench uploads. Correlation includes public IPv6 and shares the JA3 catalog with ATT&CK mapping.
- **Worker sizing and settings.** Size workers from cgroup CPU and memory limits and use an explicit multiprocessing context. Resolve LLM environment defaults when no explicit saved override exists and project public settings from the sensitive-key inventory.
- **Saved settings in forked workers.** Created the saved-config file lock per process so workbench and API workers no longer fell back to env-only keys or failed with "Evidence persistence did not complete".
- **Non-finite beacon metrics in strict JSON.** Replaced Pandas `NaN` values for unmeasured `jitter_pct` / `dominant_interval` with `null` so agent submissions no longer fail with `offline_worker_failed`.
- **TLS certificate extraction & stage wiring.** Parsed `tshark` quoted/comma-joined fields, evaluated certificate expiry at capture time, fixed server endpoint direction, wired TLS alerts / YARA matches / DNS tunneling into correlation, timeline, and ATT&CK mapping, and attached `src_ip`/`dst_ip` to carved files.
- **Timeline accuracy & periodicity scoring.** Used observed capture timestamps without inventing times, prevented cross-day bucket collisions, and fixed perfectly regular flows scoring as least periodic.
- **Parser & runtime resilience.** Isolated malformed packet/Zeek lines with skip counts, removed Streamlit import requirements from the pipeline, prevented rDNS from mutating the global socket timeout, honored the OSINT cache setting in headless API/worker runs, and fetched the Wireshark source from wireshark.org's all-versions archive URL (the image ships TShark 5.0.0).
- **Workbench, API, and agent reliability.** Fixed offset-aware key expiry handling, chronological `since` comparison and cursor validation on IOC feeds, cached PDF invalidation after report rewrites, transactional settings validation + `400 invalid_json`, agent launcher Docker-outage retries and cancellation cleanup, and privacy-mode label consistency and race-free refreshes.

### Removed

- Unused runtime dependencies (`matplotlib`, `pyshark`, `scapy`, `ujson`, `tqdm`), Kaleido and Chrome, `streamlit` from `requirements-runtime.txt` (moved to optional `legacy` extra), the unused `app/analysis/ioc_scorer.py` module, and the empty `pcaps/__init__.py` package marker.

## [3.1.0] - 2026-10-31

### Added

- Case-scoped, expiring agent credentials with evidence/flow pagination, immutable analysis citations, request budgets and audit records.
- Local stdio MCP tools for threat hunting, optional idempotent offline capture submissions, and cited investigation drafts that require analyst review.
- Traffic replay and endpoint volume views, with Dashboard Top 10 summaries and complete protocol drill-down in Investigate → Traffic.

### Changed

- Store new analysis timestamps with explicit UTC offsets so newer analyses invalidate cached PDF reports correctly on hosts outside UTC.
- Reorganize protocol/endpoint charts and shared page spacing for readability; distinguish all-capture totals from replay samples.
- Discover available models after successful LM Studio, OpenAI-compatible or Anthropic connection checks.
- Use the exact dashboard heading **Deep-Dive Visualization**.

### Security

- Refresh signed runtime packages for the release and require patched Python and pip-wheel package revisions, including advisories published after the initial candidate acceptance.

- Run every agent capture in a new restricted container with only its own read-only input and private scratch storage. Keep the Docker socket exclusively in a trusted launcher; remove job containers before publishing worker results or timeout acknowledgements, and stop cancelled jobs as a whole.
- Bound parser-controlled result bytes, JSON depth and allocation before API persistence; retain trusted isolation receipts separately from parser output.
- Require native amd64 and arm64 CI jobs, including real cross-job filesystem/process/network controls, packaged tests and image scans.
- Replace the Debian runtime with a minimal, signature-verified public Wolfi
  runtime containing patched native libraries. Keep Debian build environments
  outside the shipped runtime.
- Compile TShark 4.6.9 and Zeek 9.0.1 LTS from pinned source archives. Compile
  Python's XML binding against patched libxml2 instead of retaining its older
  bundled library; pin the offline chart browser and verify its archive hash.
- Check native versions and actual XML linkage during every image build. Fail
  CI on all high/critical runtime advisories, including unfixed advisories, and
  retain the raw scan, SBOM and supplementary native component manifest.

### Deployment and review limits

- This release supports trusted local users with loopback-bound services and local stdio MCP. Remote MCP transport, multi-user authentication, per-stage checkpoint/resume and externally anchored attempt history remain follow-up work.
- The managed deep security scan was retried on release day but could not start: its read-only workers require a managed filesystem permission profile unavailable in this session. Completed source review, regression, native isolation and image/dependency scans are separate evidence; no completed deep scan is claimed.
- Back up the protected random encryption key together with saved configuration. Rolling back to a legacy image requires separate volumes restored from pre-migration backups.

## [3.0.0] - 2026-08-03

Version 3 introduces a new analyst-first web workbench while preserving PCAP Hunter's existing analysis engine, saved configuration, OSINT cache, case evidence, and integrations API.

### Why 3.0.0

This is a major-version release because the primary application experience moves from the legacy Streamlit navigation model to a production React workbench served by the Python application. The analysis pipeline and persisted data remain compatible, but the information architecture, interaction model, responsive behavior, and deployment path have changed substantially.

### Added

- **Responsive analyst workbench** with dedicated Analyze, Dashboard, Findings, Investigate, Reports, Cases, and Settings destinations.
- **Hierarchical geographic aggregation** that groups global destinations by continent, then country, then city as analysts zoom in, without discarding underlying endpoints.
- **Expandable destination inventory** organized as continent → country → city → endpoint, with aggregate packet counts and the selected path opened by default.
- **Shared visualization filtering** across protocols, timeline ranges, destination search, and the world map.
- **Functional deep-dive shortcuts** for the world map, Top IPs and domains, Sankey flow, network graph, attack timeline, packet-size and inter-arrival histograms, and traffic heatmap.
- **Privacy-safe documentation mode** that irreversibly replaces capture-specific addresses, hostnames, case details, filenames, email addresses, paths, and precise locations.
- **Sanitized current-workbench screenshots and Figma handoff assets** for public documentation and design review.

### Changed

- The production Docker image now builds the React client and serves it through the Python web application on port 8501.
- The world-map panel uses a taller responsive canvas and scales its projection to fill the available area without distorting the map.
- Protocol legends, selected-destination metadata, evidence identifiers, and table values wrap or resize instead of being clipped.
- Run progress, findings, evidence, traffic analysis, ATT&CK hypotheses, reports, cases, and settings now share a unified workbench state.
- The README introduction and visual overview now describe and show the version 3 experience.
- CEF exports, API metadata, documentation, tests, and frontend package metadata now report version 3.0.0.

### Fixed

- Protocol and time selections now recalculate map endpoints and traffic weights instead of only changing local chart appearance.
- City-level grouping now combines endpoints that resolve to the same city while retaining individual endpoint details.
- Additional-traffic-view controls now route to unique, focusable visualization destinations.
- Docker-aware LLM URL tests now isolate the intended host-bridge behavior from non-container URL normalization.
- Background job and case persistence paths handle queue failure, cancellation, stale state, and repeated saves more consistently.

### Validation

- Canonical Docker formatting, lint, and backend suite: 1,052 passed, 22 skipped, 0 failed.
- Frontend interaction suite: 24 passed, 0 failed.
- Sites delivery suite: 4 passed, 0 failed.
- Production Docker health, SQLite integrity, configuration persistence, and OSINT-cache persistence verified after rebuild.

## [2.1.0] - 2026-07-17

Version 2.1 adds explicit control over how much analysis evidence is sent to an LLM, while improving report grounding, background-processing parity, and performance on larger investigations.

### Why 2.1.0

This is a minor-version release because it adds backward-compatible, user-facing LLM controls and meaningful runtime improvements without intentionally removing API routes, changing authentication contracts, or requiring a destructive data migration. Existing installations adopt a safe 32K-token default with a 50% input budget; saved cases and configuration continue to load, and SQLite schema updates remain automatic.

### Added

- **Adjustable model context window** in Config → LLM Integration, ranging from 10K to 1M tokens and persisted across sessions.
- **Conservative 50% input budget** that scales retained flows, IOCs, OSINT records, protocol evidence, and other report context with the selected window while reserving the other half for output and provider/tokenizer variance.
- **No context window limit** option that disables the slider and sends all available sanitized analysis context in one request, including through LM Studio's OpenAI-compatible endpoint.
- **Shared context-budget utilities and tests** covering normalization, multilingual token estimates, proportional evidence limits, prompt fitting, output caps, and unlimited mode.

### Changed

- **LLM reports are more evidence-grounded** with clearer coverage statements, observed-versus-inferred distinctions, deterministic ATT&CK constraints, calibrated uncertainty, and richer IOC/risk evidence.
- **Background and API-triggered reports now receive foreground-equivalent context**, including correlations, flow anomalies, JA3 evidence, reverse DNS, final ATT&CK mapping, capture metrics, completed stages, and warnings.
- **Case storage scales better** through WAL mode, busy timeouts, bounded list queries, batch IOC reads/writes, deterministic compressed JSON, and a stale-job lookup index.
- **Large dashboards remain responsive** by capping browser-side profile samples, time-stratifying flow markers, and aggregating long capture timelines without dropping volume totals.
- **Geographic selectors use cached indexes** instead of repeatedly scanning the complete city dataset on every Streamlit rerun.
- **Docker builds use a bind-mounted wheelhouse**, keeping build artifacts out of the runtime image, and Streamlit's supported floor is now 1.50 for the current width/iframe APIs.

### Fixed

- Database-backed API keys are authenticated once per request and their resolved names are reused for accurate audit logging.
- Persisted false-valued settings, including the unlimited-context toggle, now survive explicit config reloads.
- Foreground and background report paths now apply the selected context policy consistently.
- Case list summaries include tags and analysis counts without loading every saved analysis.

## [2.0.0] - 2026-07-14

Version 2 turns PCAP Hunter into a more evidence-aware investigation workbench and strengthens both interactive and headless analysis paths.

### Added

- **Dedicated MITRE ATT&CK Analysis workspace** with versioned technique hypotheses, supporting evidence, applicable Detection Strategy context, analyst dispositions, coverage gaps, and ATT&CK Navigator export.
- **Capture-quality telemetry** covering packet and flow scale, parse ratio, capture time window, sampling limits, pipeline warnings, completed stages, and detector availability.
- **Persistent ATT&CK and capture context** in saved analyses and API results; IOC feeds now include related technique IDs across contributing analyses.
- **Validated Streamlit uploads** that stream `.pcap` and `.pcapng` files in bounded chunks, enforce file and batch limits, validate magic bytes, and roll back partial batches.
- **LLM-optional evidence snapshot** so parsed flows, artifacts, correlations, stage status, and warnings remain visible when the narrative is skipped or unavailable.
- **Two additional real-app screenshots** for MITRE Analysis and API Key Management, with isolated capture data, IPv4/IPv6 pixel redaction, and a final OCR audit.

### Changed

- **Integrations API submission lifecycle** now initializes the worker queue only for accepted submissions and removes provisional uploads and cases if queueing or persistence fails.
- **Readiness checks** no longer initialize the background job queue as a side effect.
- **Docker LM Studio routing** adapts loopback and private host addresses to `host.docker.internal` for local-compatible providers.
- **Case analysis updates** use an upsert that replaces stale IOC rows without deleting the parent analysis record.
- **PDF timestamps** are emitted consistently in UTC.
- **Navigator exports** now declare the current Navigator 5.3.2 application version while retaining layer schema 4.5.
- **Version metadata** is unified at `2.0.0` for the package, FastAPI schema, documentation, tag, and GitHub release.

### Fixed

- HTTP payload carving now decodes compact and colon-separated tshark byte-array output before hashing and writing files.
- Capture metrics tolerate flows with missing or malformed timestamps instead of failing the MITRE workspace.
- ATT&CK mappings restored from SQLite remain normalized in session state, so analyst dispositions and notes survive Streamlit reruns.
- The LLM evidence snapshot now reads the canonical `parsed_packet_count` capture metric.
- Rejected API uploads no longer leave orphaned files or empty cases when the queue is full or cannot initialize.

### Docs

- Rewritten README visual tour covering all ten primary tabs with actual Docker UI captures.
- Updated English and Traditional Chinese manuals for MITRE analysis, capture coverage, and Docker-hosted LM Studio routing.
- Updated Integrations API examples for capture metrics, ATT&CK mappings, IOC technique IDs, and cleanup semantics.

## [1.0.0] - 2026-04-22

First stable release. Production-ready installer, hardened pipeline, polished UX, and brand identity.

### Added
- **Brand identity** — logo, favicons (16/32/48/180/512/ico), header mark, and PDF cover-page logo with tagline. Source SVG + `scripts/build_logo_assets.py` to regenerate raster assets.
- **Visual tour in README** — eight redacted screenshots covering every tab, captured by `scripts/capture_screenshots.py` (Playwright + two-pass IP redaction with DOM bounding boxes and tesseract OCR fallback for canvas-rendered grids).
- **Auto-crop screenshot pipeline** — capture script trims trailing whitespace and any post-content duplicate render, so README screenshots stay tight to actual content.
- **PDF report dashboard charts** — protocol distribution, top talkers, flow timeline, network graph, and world map are now embedded directly in the PDF (rendered via kaleido) for static handoff.
- **Cross-platform unified installer** (`scripts/install.py`) — single Python script handles macOS (`brew`), Linux (`apt`), and Windows (`winget` → `choco` → `scoop`). Idiomatic per-platform wrappers (`make install`, `scripts/install.ps1`) all delegate to it. Flags: `--check-only`, `--skip-system`, `--skip-python`, `--dry-run`, `--yes`.
- **Windows installation support** — native install path via PowerShell wrapper that bootstraps Python if missing.
- **Dependency preflight** — startup check shows a red banner at the top of every page if any required system binary is missing, eliminating silent empty-dashboard failures from a missing `tshark` or `zeek`.
- **`make verify` pre-commit gate** — single command runs format check + lint + full test suite. Mirrors CI exactly.
- **Enriched LLM report prompts** — per-section evidence routing with structured context (correlations, beacons, DNS, TLS, OSINT) replaces the prior monolithic prompt.

### Changed
- **PDF cover page redesign** — logo + tagline above the title, with classification banner and metadata block.
- **Kaleido upgraded to 1.x** — 0.x reaches end-of-life September 2025; 1.x is the active branch.
- **Testing discipline overhauled** — production-shape test data (real `CorrelationSignal` dataclasses, real DataFrames, nested dicts the pipeline actually produces) instead of simplified inputs. New integration tests cover every PDF section and chart.
- **Version bumped to 1.0.0** with consolidated release notes.

### Fixed
- **WeasyPrint PDF export on macOS** failed with `OSError: cannot load library 'libgobject-2.0-0'` because dyld doesn't search `/opt/homebrew/lib` by default. Fix sets `DYLD_FALLBACK_LIBRARY_PATH` before the WeasyPrint import.
- **PDF generation crashed on correlations** with `TypeError: expected str instance, CorrelationSignal found` — `c.signals` is a list of dataclasses, not strings. Fix extracts `.name` before joining.
- **LLM reports showed duplicate section headings** because prompts wrapped section names in `**bold**`, which LLMs echoed back. Fix removes the wrap and adds a leading-title strip as safety net.
- **Pre-deployment hardening pass** — security (input validation, ReDoS prevention), structured logging, type-hint coverage, expanded test coverage.

### Docs
- Visual tour in README with 8 redacted screenshots.
- Updated installation docs with Windows + WSL2 + Docker paths.
- Multi-language user manuals (EN + zh-TW) refreshed.

## [0.6.0-alpha] - 2026-04-07

### Added
- **Parallel Pipeline Execution**:
    - PyShark packet parsing and Zeek log processing now run concurrently via `ThreadPoolExecutor`.
    - HTTP carving runs in parallel with DNS/TLS/Beaconing analysis.
    - Tshark `-c` flag optimization enforces packet limits at the tshark level for zero-waste I/O.
    - Configurable via `PARALLEL_PARSE_ENABLED` and `MAX_PARALLEL_WORKERS` in `app/config.py`.
- **Multi-PCAP Batch Upload**:
    - Upload and analyze multiple PCAP files simultaneously with automatic batch mode detection.
    - Cross-file correlation detects shared IPs, domains, and JA3 fingerprints across files.
    - Per-file summary cards and aggregated batch metrics in the dashboard.
    - Resource limits: 50 files max, 1 GB per file, 5 GB total (configurable).
- **Bulk Reverse DNS Resolution**:
    - Parallel rDNS resolution for all public IPs via ThreadPoolExecutor.
    - Dedicated SQLite cache with 7-day TTL to avoid redundant lookups.
    - Resolved hostnames displayed throughout the dashboard (Top 10 tables, correlation, OSINT).
- **Threat Summary Panel**:
    - Five-metric panel at the top of the dashboard: Risk Level, Total Alerts, Beacon Candidates, YARA Hits, and Cert Issues.
    - Corroboration-based escalation: requires 2+ signal categories for Medium; YARA or high-confidence OSINT for High/Critical.
- **Sankey Flow Diagram**:
    - Client IP → Service Port → Server IP flow visualization alongside the network communication graph.
    - Automatic flow normalization: well-known port side (< 10000) determines server direction.
    - Ephemeral ports (>= 10000) excluded; namespaced nodes prevent cross-column merging.
    - Human-readable port labels (e.g., "443 (HTTPS)", "53 (DNS)").
- **Dashboard Detection Panels**:
    - Beaconing candidates (0.6+ threshold), YARA matches, and TLS certificate risks surfaced directly on the dashboard.
- **Cross-Indicator Correlation Section**:
    - Dedicated dashboard section for the correlation engine's composite threat scores.

### Changed
- **Threat Scoring Overhaul**:
    - Replaced linear summation with independence-complement formula (`1 − Π(1 − wᵢsᵢ)`) for composite scoring.
    - Introduced tiered signal architecture: Tier 1 (OSINT definitive), Tier 2 (behavioral), Tier 3 (contextual).
    - Added strong-signal floors: confirmed VirusTotal detections set minimum score regardless of other factors.
    - Tier 3 signals alone capped at "medium" severity.
- **Beacon False-Positive Reduction**:
    - Infrastructure allowlist (1.1.1.1, 8.8.8.8, 9.9.9.9, etc.) applies ×0.15 penalty.
    - Protocol awareness: ICMP, NTP, mDNS, SSDP, IGMP flagged as inherently periodic (×0.2).
    - Service port penalties: HTTPS (×0.5), IMAPS (×0.2), Apple Push (×0.2), MQTT (×0.3).
    - High-volume large-payload filter (×0.3 when >200 packets + >500 avg bytes).
- **LLM Report Generation**:
    - Restructured system instructions: Characterize → Identify → Assess → Recommend workflow.
    - Added severity calibration guide with concrete examples per severity level.
    - Built-in false-positive awareness section to prevent over-rating benign traffic.
    - Pre-computed correlation verdicts, risk distributions, and top threats passed to LLM context.
- **Dashboard Layout**:
    - Sankey diagram placed alongside the network communication graph.
    - Correlation moved from inline display to its own dedicated section.
    - Beacon display threshold raised from 0.5 to 0.6.

### Fixed
- **Test Suite**: Updated test IPs from infrastructure-allowlisted addresses (1.1.1.1) to private ranges (10.0.0.1) to prevent false test failures.
- **Lint Issues**: Resolved pre-existing E501, F841, unused import, and import sorting issues across multiple modules.

## [0.5.1-alpha] - 2026-01-05

### Added
- **Cascading Home Location Selectors**: Replaced raw coordinate input with intuitive Continent -> Country -> City dropdowns in the Config tab.
- **Granular Data Management**: Added dedicated buttons to clear PCAP data, OSINT cache, and Case/Analysis records independently.
- **Geographic Utilities**: New `geo_data.py` utility handling worldwide city datasets for precise location resolution.

### Changed
- **Dashboard Aesthetics**: 
    - Refined flow timeline with optimized marker sizes, opacity, and professional color palettes.
    - Moved timeline legends to the bottom for a cleaner interactive workspace.
    - Improved sectioning with custom 'card' styles and subtle borders.
- **Filter Persistence**: The "Exclude Private IPs" toggle is now persistent across all chart interactions and integrated into the "Clear All Filters" logic.
- **Enhanced OSINT Table**: Added Country and City columns to the IP OSINT results for better immediate context.

### Fixed
- **LLM Context Overflow**: Implemented aggressive sanitation and list truncation for flow data to prevent token limit issues with large PCAPs.
- **UI Performance**: Updated deprecated Streamlit parameters for better layout stability across different browser widths.
- **Syntax & Safety**: Resolved minor syntax errors in dashboard logic and improved error handling in data clearing operations.
- **Test Coverage**: Added 61 new/updated unit tests covering geographic resolution and repository resets.

## [0.5.0-alpha] - 2026-01-05

### Added
- **MITRE ATT&CK Mapping**: 
    - Automated mapping of detected behaviors and IOCs to the MITRE ATT&CK framework.
    - Identification of Kill Chain phases and overall campaign severity.
- **Attack Narrative Generation**:
    - AI-driven synthesis of timeline events into a coherent security narrative.
    - Professional reporting in multiple languages (English, Chinese, Japanese, etc.).
- **IOC Priority Scoring**:
    - Automated risk assessment system that ranks indicators (Critical to Low) based on OSINT, behavior, and context.
    - Factors include C2 beaconing scores, VirusTotal detections, DGA likelihood, and JA3/JA3S fingerprinting.
- **Case Management System**:
    - A dedicated investigation workspace to track findings, manage observables, and store case notes.
- **Advanced DNS & TLS Forensics**:
    - Enhanced DGA detection using Shannon entropy and tunneling analysis.
    - Comprehensive TLS analysis including certificate chain validation and JA3 fingerprinting.
- **YARA Scanner**:
    - Real-time YARA scanning of files carved from HTTP traffic.
- **PDF Report Export**:
    - Professional, formatted PDF reports containing executive summaries, interactive chart snapshots, and technical details.

### Fixed
- **System Stability**: Resolved missing `pango` dependency issue causing PDF generation failures on macOS.
- **UI Architecture**: Fixed a `NameError` in the main dashboard and restored the missing "LLM Analysis" tab for better flow.
- **Test Integrity**: Fixed environmental issues preventing the execution of the 300+ test suite.

## [0.4.0-alpha] - 2025-12-30

### Added
- **Live Traffic Capture**: 
    - Real-time local traffic capture using `tshark` directly from the Upload interface.
    - Automatic integration of captured PCAPs into the analysis pipeline.
- **Enhanced OSINT & Device ID**:
    - **GeoIP Integration**: Added City and Country of origin for public IPs in OSINT results.
    - **Hardware Identification**: New "Devices/MACs" tab listing MAC addresses and their manufacturers via OUI lookup.
- **Advanced Dashboard Visualizations**:
    - **TopN Analysis**: Tabulated and graphical analysis for top IPs, Ports, Protocols, and Domains.
    - **Interactive Timeline**: Added a range-slider to the flow timeline, enabling dynamic cross-filtering of all dashboard components (Map, Pie Chart, Bubble Chart, Tables).
- **Packet Metrics**: Extracted packet lengths and added a distribution histogram to the dashboard.

### Changed
- **UI Architecture**: Moved the LLM Threat Report to a dedicated "LLM Analysis" tab for better workspace organization.
- **Packet Parsing**: Updated the pipeline to extract Ethernet MAC addresses and individual packet lengths.


## [0.3.0-alpha] - 2025-12-29

### Added
- **Multi-Language Reporting**:
    - Generates threat reports in 9 supported languages: US English, Traditional Chinese (Taiwan), Simplified Chinese (Mainland), Japanese, Korean, Italian, Spanish, French, and German.
    - Includes proper prompt engineering for region-specific terminology (e.g., Taiwan vs Mainland China usage).
- **Report Management**:
    - **Re-run Report**: Added a button to regenerate only the LLM report using existing artifacts, saving time when switching languages or models.
    - **Clear All Data**: New button to wipe all uploaded PCAPs, Zeek logs, and carved files for a clean workspace.
- **Improved Report Reliability**:
    - Refactored report generation to process sections (Executive Summary, Key Findings, etc.) individually, preventing timeouts and token limit issues on long reports.

### Fixed
- **OSINT Dialogs**: Resolved `StreamlitAPIException` when selecting rows in OSINT tables by improving session state tracking for dialogs.
- **Language Persistence**: Fixed an issue where the selected report language would reset during a re-run by adhering to strict session state binding.
- **Section Localization**: Localized all report section headers (e.g., "Key Findings") for all supported languages, ensuring the entire report is translated.
- **Report Truncation**: Increased token limits for "Recommended Actions" and refined prompts to ensure actionable advice is not cut off.

## [0.2.0-alpha] - 2025-12-01

### Added
- **Interactive World Map**:
    - Visualizes traffic flows with variable line thickness based on packet volume.
    - Supports cross-filtering: clicking a location or connection filters the Protocol and Flow charts.
    - Added a "Clear Selection" button to reset the dashboard view.
- **Dashboard Tab**: A new dedicated tab for high-level visualization (Map, Protocols, Flows) and the LLM Report.
- **Robust Binary Discovery**:
    - Automatically detects `tshark` and `zeek` binaries in common macOS locations (e.g., Wireshark.app, Zeek.app).
    - Added visual status indicators in the **Config** tab to show if binaries are found.
- **Runtime Logging**: A new "Runtime Logs" expander in the **Config** tab to capture and display errors during pipeline execution.
- **Unit Tests**: Added comprehensive tests for charts (`tests/test_charts.py`) and filtering logic (`tests/test_utils.py`).

### Changed
- **Performance Optimization**: Replaced `pyshark` with direct `tshark -T fields` execution for packet parsing, significantly improving speed for large PCAPs.
- **UI Refinements**:
    - Renamed "PyShark parsing" to "Parsing Packets" to reflect the backend change.
    - Renamed "Run PyShark" checkbox to "Run Packet Parsing (Tshark)".
    - Improved map prominence by increasing its height and width.
- **Configuration**:
    - Default LM Studio URL updated to `http://localhost:1234/v1`.
    - `DATA_DIR` changed to `./data` to avoid read-only file system issues.

### Fixed
- **Crash on Map Reset**: Fixed `StreamlitValueAssignmentNotAllowedError` by using a dynamic widget key for the map, ensuring clean resets.
- **Binary Detection**: Resolved issues where `tshark` and `zeek` were not found even when installed.

### [0.1.0-alpha] - 2025-11-24
### Added
- **WHOIS Lookup**:
    - Interactive WHOIS modal for IPs and Domains in the OSINT tab.
    - Displays Registrar, Dates, Registrant Info, and Name Servers in a structured layout.
    - Powered by `python-whois` with robust error handling.
- **Reverse DNS**: Added PTR record resolution for public IPs in the OSINT enrichment pipeline.
- **OSINT Tab**: Moved OSINT findings to a dedicated tab with separate views for "IP Addresses" and "Domains".
- **Zeek DNS Integration**: Automatically merges domains found in Zeek's `dns.log` into the OSINT artifacts list.

### Changed
- **UI Layout**:
    - Reorganized main tabs to include "🕵️ OSINT".
    - OSINT results now use interactive DataFrames with click-to-view functionality.
    - WHOIS dialog layout improved to stack fields vertically for better readability.

### Fixed
- **Missing Domains**: Resolved issue where domains from Zeek logs were not appearing in OSINT results.
- **IP WHOIS**: Fixed failures when querying WHOIS for IP addresses by improving the lookup logic and error handling.
