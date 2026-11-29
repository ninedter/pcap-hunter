# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Added

- **LLM subscription authentication.** OpenAI and Anthropic gain an **Authentication** choice: *API key* (default) or *Subscription*, which writes the report through the analyst's own signed-in `codex` or `claude` CLI. In Docker, run `make subscription-bridge` on the host; the helper listens on `127.0.0.1:28765`, requires a bearer token and rejects browser requests. pcap-hunter never reads or stores subscription credentials.
- **Connection-level beacon detection.** Beaconing is now also scored across the separate connections one host makes to the same destination and port, so a beacon that reconnects for every check-in is found. Rows carry `aggregation` (`flow` or `connection`) and `connections`.
- Zeek `files.log`, `notice.log`, `weird.log` and `x509.log` are collected when Zeek produces them.
- Analyses report partial coverage instead of hiding it: new warnings `pyshark_timeout`, `pyshark_lines_skipped`, `zeek_rows_capped` and `zeek_bad_lines`, per-log Zeek row accounting, and OSINT `limits` / `provider_health` / `warnings`.
- OSINT retries `429` and `5xx` answers with backoff (honouring `Retry-After`), stops querying a provider that keeps failing for the rest of the run, and queries at most 100 domains per run with DNS-flagged domains first.
- IOC feed errors `invalid_since` and `invalid_cursor` (422), and agent job error codes `agent_job_deadline_exceeded` and `agent_launcher_failed`.
- Workbench: `GET /api/ui/jobs` for lightweight progress polling, drag-and-drop capture upload with client-side checks (extension, 50 files, 1 GB per file, 5 GB total), and run-queue rows that show failed and cancelled jobs.
- `make run-web` / `make web-build` to build and serve the v3 workbench on the host for development, mirroring the Dockerfile's frontend build and `uvicorn` command.
- `make lock` and `make lock-check` to recompile the three `uv` lock files and detect drift from their inputs.
- A committed synthetic capture (`tests/fixtures/e2e_small.pcap`, with its deterministic generator) so the end-to-end pipeline tests run by default instead of skipping; real captures can still be supplied through `PCAP_HUNTER_E2E_PCAP`.
- Grouped weekly Dependabot updates for GitHub Actions, Docker base images, Python inputs and the frontend.

### Changed

- **More periodic web traffic is now listed as beaconing.** The score multiplier for ports 80 and 443 changed from 0.3 / 0.15 to 0.8, so a strongly periodic HTTP(S) flow is no longer suppressed below the reporting thresholds. Expect more web beacon candidates, including benign keep-alives, to review.
- DNS and TLS analysis read the whole Zeek log (up to 200,000 rows each for `dns.log` and `ssl.log`) instead of the first 2,000 rows; only the stored and displayed copy is limited to 2,000 rows. Findings late in a long capture are no longer missed.
- DGA scoring is reworked around pronounceability (common letter pairs, vowel and consonant runs), digit mixing and length-normalised entropy, with subdomain labels weighted lower. Brand names with one odd property are no longer flagged; scores differ from earlier releases.
- DNS tunneling and per-domain grouping use the registrable domain, including multi-part suffixes such as `co.uk` and `com.tw`; fast flux counts only responses that introduce a new address, and query rates are measured over at least five seconds.
- Exfiltration findings are directional: every row has the sender as `src` and a `direction`, both orientations of a host pair are checked, and a download from a public server to an internal host is no longer reported.
- C2-suspect ports support an ATT&CK mapping only with sustained use, and with lower confidence when nothing else corroborates them; reply traffic from well-known services is ignored.
- `pyshark_packet_limit`: omitting it now applies the 200,000-packet default (previously no cap was applied, despite the documentation), and `0` means unlimited. API callers that relied on omitting the field to parse everything must now send `0`.
- Packet parsing has a 900-second time limit; when it is reached the flows parsed so far are kept and the run is marked partial.
- The OSINT response cache setting is honoured by the API and worker paths (it was only effective inside the legacy Streamlit interface), and IPv6 addresses are included in OSINT enrichment and top-N selection.
- Key `expires_at` and feed `since` accept a trailing `Z` or a UTC offset; an unparseable `expires_at` now returns 422 instead of 400 (code `invalid_expires_at` unchanged).
- STIX feed timestamps are UTC with a `Z` suffix.
- Workbench Findings shows a verdict derived from the analysis's actual risk, with loading, error and empty states; fixed sample text that did not come from the analysis is removed, and indicator counts show the saved total when only part is loaded.
- Agent job status no longer exposes parser-reported stages; a running job shows one fixed stage. Agent ingest receipts are schema version `"2"`.
- The workbench loads faster with many cases: listing cases no longer decompresses each analysis's evidence, and progress polling fetches only the job list.
- CI reports Ruff (now including `scripts/`) and frontend unit-test failures from a fast `quick` job that does not wait for the native image build, compiles Zeek with all runner cores, and rebuilds and rescans `main` twice a week. The required `test` check now also requires `quick`.
- Documentation states that Docker is the supported way to run the v3 workbench, that `make run` starts the legacy Streamlit interface, and that Python 3.13 is the supported version; the user manuals are marked as describing the legacy interface. The Traditional Chinese README and agent guide are brought up to date.

### Fixed

- **Analyses started from the workbench or API could not read saved settings in v3.1.0, and could fail outright.** The saved-configuration file lock was created in the server process and then inherited by the forked analysis worker, which the lock library refuses to use. Workers silently fell back to environment-only API keys and default YARA rules, and jobs failed with "Evidence persistence did not complete". The lock is now created per process.
- **Agent capture submissions failed with `offline_worker_failed` whenever a beacon row had an unmeasured metric.** Pandas stored the missing `jitter_pct` / `dominant_interval` as `NaN`, which the strict result encoder rejects. Unmeasured metrics are now `null`, and the worker replaces any non-finite number before writing its result.
- TLS certificate extraction returned no certificates from real captures because tshark's quoted, comma-joined field output was not parsed. Certificates are now extracted, expiry is judged at capture time rather than today, and the server endpoint is reported correctly whichever direction the certificate travelled.
- TLS alerts, YARA matches and DNS tunneling findings now reach correlation, the timeline and ATT&CK mapping; mismatched stage output shapes had silently dropped them. Carved files record their source and destination addresses so a YARA match can be tied to a host.
- Timeline and narrative events use the time each event was observed in the capture; events without an observed time are no longer given an invented one. Timeline buckets no longer merge the same clock minute from different days.
- A perfectly regular flow (zero variation between intervals) scored as the least periodic instead of the most.
- One malformed packet line or Zeek log line no longer discards the rest of the capture or the whole log; skipped lines are counted and reported.
- The analysis pipeline can be imported and run where Streamlit is not installed; reverse-DNS lookups no longer change the process-wide socket timeout.
- Jobs interrupted by a restart are recovered reliably: queued jobs are re-dispatched (or failed with `input_missing_after_restart` when the upload is gone), a periodic sweep fails jobs whose worker died, a heartbeat runs through long OSINT and LLM stages, and a finished job's state is never overwritten. A killed worker no longer breaks all later submissions.
- API keys with an offset-aware expiry no longer cause errors when used or listed; an unreadable stored expiry is treated as expired.
- The IOC feed compared `since` as text, which mis-ordered timestamps with different offsets, and silently restarted at the first page on a malformed cursor.
- The cached PDF report is regenerated after the LLM narrative is rewritten, not only after a new analysis.
- Workbench settings are validated before saving (a rejected save changes nothing and names each field), concurrent saves no longer drop each other's changes, and malformed JSON bodies return 400 `invalid_json` instead of a server error.
- Agent jobs no longer wait forever when the launcher or Docker is down (they fail with `agent_job_deadline_exceeded`); the launcher survives Docker outages and retries a refused job before reporting `agent_launcher_failed`; cancelled and closed jobs have their temporary input removed, and a cancelled job can no longer gain an analysis.
- Workbench privacy mode uses the same replacement label for a host on every screen and export, hides map coordinates, and replaces whole capture filenames; a slow background refresh can no longer overwrite a newer one; a low score is shown as assessed only when a reputation provider actually answered.
- The standalone installer and README no longer claim that kaleido bundles its own browser; they explain how to provide Chrome/Chromium for PDF chart images when the render check fails.

### Security

- The workbench sends a Content-Security-Policy on every response that restricts scripts, styles, images, fonts and connections to its own origin and forbids framing.
- Rendered AI reports no longer load images; an `[image omitted]` placeholder is shown, so report text cannot make the analyst's browser contact a remote host.
- Changing a provider's API URL to a different host without entering a new key clears the stored key instead of sending it to the new host.
- Agent ingest receipts are built from broker-held facts. Tool versions, rule hashes and timestamps reported by the untrusted parser are kept only under `parser_asserted`, and `analyzed_at` is stamped by the broker.
- Agent auditing fails closed: if an audit record cannot be written the response is withheld and the agent receives 503 `agent_audit_unavailable` with `Retry-After`.
- STIX patterns escape backslashes as well as single quotes, so an indicator value cannot break out of its string literal.
- The API-key lockout warning points to the supported recovery path (bootstrap `PCAP_HUNTER_API_KEY`, then `POST /api/v1/admin/keys`) instead of a screen the v3 workbench does not have.
- LLM keys supplied through environment variables (`OPENAI_API_KEY`, `LMSTUDIO_API_KEY`) are only sent to the provider's default or environment-configured base URL. If the saved base URL points elsewhere the key is withheld and the job records `llm_env_key_withheld_base_url_changed`.
- API key `expires_at` must fall between 1971-01-01 and 8999-12-31 (422 otherwise); an unreadable stored expiry counts as expired and no longer breaks key listing or API start-up.
- The agent broker selects jobs by the parsed `_agent_id` option, so a workbench upload whose filename merely contains that text is never handed to the agent parser.
- Unhandled workbench errors return a JSON 500 that still carries the security headers; LLM base URLs given as bare integer, hex or IPv4-mapped IPv6 hosts are rejected.
- A parser container that fails after it has started is failed once instead of being retried.
- The Docker image fetches Wireshark 4.6.9 from wireshark.org's all-versions archive; the previous download URL now returns 404.

### Removed

- The empty, unused `pcaps/__init__.py` package marker.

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
