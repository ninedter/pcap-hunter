# PCAP Hunter

[![CI](https://github.com/ninedter/pcap-hunter/actions/workflows/ci.yml/badge.svg)](https://github.com/ninedter/pcap-hunter/actions/workflows/ci.yml)
[![Version: v3.1.0](https://img.shields.io/badge/version-v3.1.0-2563eb.svg)](CHANGELOG.md#310---2026-10-31)
[![Python 3.13](https://img.shields.io/badge/python-3.13-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **[繁體中文版 README (Traditional Chinese)](docs/zh-TW/README.md)**

**PCAP Hunter** is an AI-enhanced threat hunting workbench that bridges manual packet analysis and automated security monitoring. It gives SOC analysts and threat hunters one place to ingest captures, follow the durable analysis pipeline, review findings, explore linked traffic visualizations, validate ATT&CK hypotheses, enrich indicators, and preserve case evidence.

The latest workbench uses **Zeek** and **TShark** for packet analysis, then adds an analyst-first interface for geographic flow aggregation, cross-filtered traffic views, evidence inventory, OSINT, reports, and optional **Large Language Model (LLM)** assistance. Deterministic evidence remains available even when an LLM or enrichment provider is unavailable.

![PCAP Hunter v3 dashboard with privacy-safe destination labels](docs/images/workbench-v3/02-dashboard.png)

See every current workspace in the [version 3 visual tour](#visual-tour).

> Documentation and design-handoff images use irreversible replacement labels such as `[IP 01]`, `[HOST 01]`, and `[CAPTURE 01]`. Raw addresses, hostnames, case details, capture filenames, secrets, email addresses, local paths, and precise home-location data are never embedded in these files.

📖 **[v3 Workbench Manual (English)](docs/en/workbench-manual.md)** | **[工作台使用手冊 (繁體中文)](docs/zh-TW/workbench-manual.md)** | **[Prebuilt Image Guide](docs/install-prebuilt-image.md)**

---

## What's new in version 3

- **A new analyst-first workbench** — the production UI is now a responsive React application with clear Analyze, Dashboard, Findings, Investigate, Reports, Cases, and Settings workspaces.
- **A proportioned, scalable world map** — global traffic stays readable as destination volume grows, grouping endpoints by continent, country, and city while preserving every underlying address.
- **Compact destination navigation** — the former flat endpoint list is now an expandable continent → country → city → endpoint hierarchy with the active path opened automatically.
- **Linked visual analysis** — protocol, timeline, search, and map selections share one filter state, so interacting with one visualization updates the other traffic views instead of becoming a visual-only selection.
- **Working visualization shortcuts** — World map, Top IPs and domains, Sankey, network graph, attack timeline, histograms, and heatmap controls now open and focus their real destinations.
- **More room without distortion** — the desktop connectivity panel is taller, the geographic projection scales with it, and responsive layouts retain readable proportions on smaller screens.
- **No hidden investigation text** — protocols, hostnames, identifiers, tables, legends, and chart marks wrap or resize instead of being silently clipped.
- **Durable analysis workflow** — run progress, cases, findings, ATT&CK hypotheses, reports, exports, OSINT, and raw evidence remain connected through a single workbench state.
- **Privacy-safe documentation mode** — an explicit opt-in view replaces addresses, hostnames, case details, filenames, locations, and other sensitive values with irreversible labels for screenshots and design handoffs.
- **Production-ready delivery** — Docker now builds and serves the React workbench directly while retaining the existing Python analysis engine, persistent configuration, OSINT cache, and authenticated integrations API.

---

## Table of Contents

- [What's new in version 3](#whats-new-in-version-3)
- [Visual Tour](#visual-tour)
- [Key Features](#key-features)
- [Integrations API](#integrations-api)
- [Architecture](#architecture)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Usage Guide](#usage-guide)
- [Configuration](#configuration)
- [Development](#development)
- [Documentation](#documentation)
- [License](#license)

---

## Visual Tour

These captures come from the production version 3 React workbench. Documentation
privacy mode irreversibly replaces addresses, hostnames, case details, capture
filenames, secrets, email addresses, local paths, and precise locations before a
screenshot is saved.

### 1. Analyze — upload, configure, and monitor

Load one capture or a batch, review the ten-stage run profile, choose whether to
generate an AI report, and follow durable background progress from the run queue.

![Analyze workspace in PCAP Hunter v3](docs/images/workbench-v3/01-analyze.png)

### 2. Dashboard — connected geographic overview

The capture scope shows packet count, parsed traffic bytes, flow count, unique
IP endpoints, and the observed time span. Byte-weighted protocol and endpoint
rankings sit alongside risk and detector status. Coverage labels distinguish
parsed flow totals from the original capture and the replay sample. The world
map still groups destinations by continent, country, and city, with the
expandable region tree preserving each underlying endpoint.

![Dashboard workspace in PCAP Hunter v3](docs/images/workbench-v3/02-dashboard.png)

### 3. Findings — verdict and next actions

The findings summary explains the current verdict, keeps pipeline coverage
visible, and provides direct next steps into capture coverage, threat intelligence,
linked traffic, and the saved report.

![Findings workspace in PCAP Hunter v3](docs/images/workbench-v3/03-findings.png)

### 4. Evidence — searchable indicator inventory

Search and filter the active batch across IPs, domains, hashes, and fingerprints.
Source capture, context, assessment, reverse-DNS names, WHOIS access, and IOC export
stay together in one inventory.

![Evidence workspace in PCAP Hunter v3](docs/images/workbench-v3/04-evidence.png)

### 5. Traffic — linked visual analysis

Investigate → Traffic adds a chronological replay of retained packet samples.
Analysts can filter by IP, protocol, or time range; play, pause, step, seek, and
inspect the full source and destination addresses, ports, protocol, and capture
timestamp. Internal, external, and special-address lanes show direction without
claiming geographic location. The replay shows its sample and truncation limits;
the existing flow timeline and deeper Dashboard visualizations remain available.

![Traffic workspace in PCAP Hunter v3](docs/images/workbench-v3/05-traffic.png)

### 6. MITRE ATT&CK — evidence-backed hypotheses

Network observations are presented as ATT&CK hypotheses rather than proof of
endpoint execution. Analysts can review confidence, disposition, coverage gaps,
and exports from the same workspace.

![MITRE ATT&CK workspace in PCAP Hunter v3](docs/images/workbench-v3/06-mitre.png)

### 7. Threat intelligence — provider-aware IOC triage

VirusTotal, AbuseIPDB, GreyNoise, OTX, and Shodan coverage stays distinct from a
provider returning no data. IP and domain triage retain verdict, ASN, organization,
score, enrichment state, and WHOIS access.

![Threat intelligence workspace in PCAP Hunter v3](docs/images/workbench-v3/07-threat-intel.png)

### 8. Raw data — inspect the underlying evidence

Flow, DNS, TLS, JA3/JA3S, Zeek, carved payload metadata, and YARA datasets remain
available with exact timestamps, capture lineage, protocol details, packet counts,
and byte counts. Saved JA3 evidence remains available after expired per-run Zeek
directories are pruned. Per-run carved files become eligible for pruning after 30 days.

![Raw data workspace in PCAP Hunter v3](docs/images/workbench-v3/08-raw-data.png)

### 9. Reports — narrative and machine-readable handoff

Review the saved AI threat report, reload saved state with **Refresh**, verify which deterministic
evidence sources and egress policy applied, download the PDF, and switch to structured export
formats without re-running packet analysis.

![Reports workspace in PCAP Hunter v3](docs/images/workbench-v3/09-reports.png)

### 10. Cases — persistent investigation tracking

Keep captures, analyses, IOCs, severity, status, tags, and analyst notes together
across sessions. Search existing cases or begin a new analysis directly from the
case workspace.

![Cases workspace in PCAP Hunter v3](docs/images/workbench-v3/10-cases.png)

### 11. Settings — one place for runtime configuration

Manage LLM and report options, threat-intelligence providers, pipeline stages,
tools and YARA, map location, API access, retention, and runtime logs. Stored
secrets stay write-only and are encrypted at rest.

![Settings workspace in PCAP Hunter v3](docs/images/workbench-v3/11-settings.png)

---

## Key Features

### AI-Powered Threat Analysis
- **Multi-Provider LLM Support** — three interchangeable backends under **Settings → LLM & reports**:
  - **LM Studio** (local) — privacy-first, air-gapped friendly; reports are generated section-by-section to fit small context windows.
  - **OpenAI** (cloud) — single-shot report with the entire evidence corpus in one full-context call.
  - **Anthropic** (cloud) — Claude via the official `anthropic` SDK (`claude-opus-4-8`, `claude-sonnet-4-6`, `claude-haiku-4-5`), single-shot with streaming.
  - OpenAI and Anthropic support **API key** authentication. Anthropic also supports **Subscription** through Claude Code. See [LLM subscription mode](#llm-subscription-mode).
- **Configurable Context Budget** — select a 10K–1M-token model window with a conservative 50% input ceiling, or explicitly enable unlimited mode to send all sanitized evidence at once.
- **Evidence-Grounded Reporting** — SOC-ready reports with severity-calibrated assessments, false-positive awareness, confidence qualifiers, a Risk Matrix rendered as a real Markdown table, and an IOC Summary table.
- **LLM-Optional Evidence View** — parsed packet, flow, IOC, correlation, stage, and warning evidence remains visible when generation is skipped or the provider is unavailable.
- **Multi-Language Reports** — 9 languages with region-specific terminology: English, Traditional Chinese (Taiwan), Simplified Chinese, Japanese, Korean, Italian, Spanish, French, German.
- **MITRE ATT&CK Analysis** — A separate Behaviors & Coverage workspace that maps network evidence to versioned ATT&CK hypotheses, links applicable Detection Strategies/Data Components, records analyst dispositions, and exports Navigator layers.
- **Capture-quality telemetry** — Packet/flow scale, parse coverage, time window, sampling limits, pipeline warnings, and detector visibility gaps are recorded alongside findings.
- **Attack Narrative Synthesis** — Translates raw events into a coherent, actionable security story.

### Cross-Indicator Correlation & Risk Scoring
- **Independence-complement formula** — Uses `1 − Π(1 − wᵢsᵢ)` (Bayesian independence model) instead of linear summation, producing diminishing returns while allowing multiple weak signals to compound meaningfully.
- **Tiered corroboration & strong-signal floors** — Confirmed Tier 1 OSINT detections (such as VirusTotal or malicious GreyNoise hits) set a minimum score floor; contextual signals alone stay bounded while multi-tier corroboration elevates indicators to High or Critical.
- **Broad signal coverage** — Aggregates signals across OSINT, beaconing, DNS (DGA, tunneling, fast flux), TLS/JA3, YARA, flow analysis, and Zeek `notice.log` / `http.log` anomalies, covering both IPv4 and IPv6 indicators.
- Produces composite threat scores per indicator with verdict classification (critical / high / medium / low) and persists correlations and the attack timeline with every saved analysis.

### Flow Analysis & Exfiltration Detection
- **Data Exfiltration Detection** — Identifies suspicious outbound:inbound byte ratios per src/dst pair (default threshold: 10:1, minimum 1 MB).
- **Port Anomaly Detection** — Flags non-standard port usage, C2 common ports (4444, 5555, 6666, etc.), and high port pairs.
- **Memory-Bounded Sampling** — per-flow packet timestamps/lengths are capped at 5,000 samples while true byte/packet totals and first/last-seen times are kept exact.

### Multi-PCAP Batch Processing
- **Multi-File Upload** — Upload and analyze multiple PCAP files simultaneously.
- **Validated Streaming Upload Intake** — The shared streaming multipart parser writes request chunks directly into destination `.pcap`/`.pcapng` files under `./data/api_uploads` by default, enforces file and batch limits plus magic bytes, and rolls back created files and the provisional case if validation or queueing fails.
- **Cross-File Correlation** — Detects shared IPs, domains, and JA3 fingerprints across files.
- **Merged Dashboard** — Aggregated results with per-file detail cards and batch summary.
- **Resource Limits** — 2 GiB per file by default (`PCAP_HUNTER_API_MAX_PCAP_BYTES`), 50 files, and 5 GiB per workbench batch. The browser reads these limits from the server.

### Concurrent Pipeline Execution
- **TShark field parsing + Zeek in parallel** — the two heaviest stages run concurrently via ThreadPoolExecutor.
- **Four-way analysis fan-out** — after the parse join, DNS, TLS, beaconing, and HTTP carving all run concurrently.
- **Per-run artifact isolation** — Zeek and carve outputs go to `data/zeek|carved/<case>_<uuid8>/` so concurrent runs never clobber each other. Expired carved run dirs are pruned on the next carve run; expired Zeek run dirs are pruned on the next Zeek run.
- **Bounded subprocesses** — every external tool call (zeek, tshark counting/carving/TLS extraction) runs under an explicit timeout.
- **Tshark `-c` optimization** — packet limit enforced at the tshark level for zero-waste I/O.

### Deep Packet Inspection & Flow Analysis
- **Multi-Engine Pipeline**: TShark fields for granular packet inspection and Zeek for protocol logs.
- **Protocol Parsing**: Automatically extracts metadata for HTTP, DNS, TLS/SSL, and SMB protocols.

### Zeek Integration
- Automated Zeek execution on uploaded PCAPs — no manual CLI required.
- Parses and correlates core Zeek logs (`conn.log`, `dns.log`, `http.log`, `ssl.log`) and collects optional `files.log`, `notice.log`, `weird.log`, and `x509.log` when present — surfacing `notice.log` alerts, `http.log` anomalies (IP-literal `Host`, rare UAs, periodic POST URIs, cleartext Basic auth), and `files.log` MD5/SHA1/SHA256 digests in IOC exports alongside carved HTTP hashes.

### Advanced DNS & TLS Forensics
- **DGA Detection** — Shannon entropy-based Domain Generation Algorithm identification.
- **DNS Tunneling** — Detects high-volume / anomalous DNS payloads.
- **Fast Flux Detection** — Identifies domains resolving to rapidly changing IP addresses.
- **JA3/JA3S Fingerprinting** — Matches TLS fingerprints against 90+ known malware signatures (Cobalt Strike, Trickbot, Emotet, QakBot, etc.).
- **Certificate Analysis** — Validates certificate chains; detects self-signed and expired certificates.

### C2 Beaconing Detection
- Statistical algorithm scoring flows based on:
  - **Periodicity** — Regularity of communication intervals (CV + entropy scoring).
  - **Jitter** — Modal interval analysis with ±20% tolerance for detecting randomized C2.
  - **Volume** — Packet count and payload size consistency.
- **False-Positive Reduction** — Multi-layered penalties to prevent benign traffic from triggering alerts:
  - Infrastructure allowlist (major public DNS resolvers)
  - Protocol awareness (ICMP, NTP, mDNS, SSDP, IGMP are inherently periodic)
  - Service port penalties (HTTPS, IMAPS, Apple Push, MQTT, SIP)
  - High-volume large-payload filtering (streaming/downloads vs. C2)

### Payload Carving & YARA Scanning
- **HTTP Payload Extraction** via `tshark` with automatic SHA256 hashing.
- **YARA Rules Config** — point **Settings → Tools & YARA** at any rules directory (scanned recursively); zero-config default is `data/yara_rules/` when present.
- **Safe Storage** — quarantined per-run directory with path traversal and symlink protection.

### Honest, Analyst-First UI
- **Central severity color system** — one palette drives every verdict badge, chart, and pill, with a one-line legend for calibration.
- **Honest provider status** — OSINT provider pills distinguish OK / cached / rate-limited / key-rejected / no-data instead of a generic error, aggregated across all queried indicators; **Settings → Threat intelligence** can live-check each configured provider.
- **Contextual empty states** — panels distinguish "ran clean" from "stage skipped/failed"; nothing renders as a silent blank.
- **Humanized tables** — UTC-labelled timestamps, progress-bar score columns, named chart axes.
- **Cross-Filtering** — unified drill-down across Map, Protocol Pie Chart, and Flow Timeline; "Exclude Private IPs" persists during exploration.
- **TopN Charts** — top IPs, ports, protocols, domains with reverse-DNS hostnames.
- **World Map** — threat-level coloring, connectivity arcs with volume-based thickness, configurable home location.

### OSINT Enrichment
Integrates with leading threat intelligence providers:
- **VirusTotal** — File hash and IP/Domain reputation.
- **AbuseIPDB** — Crowdsourced IP abuse reports.
- **GreyNoise** — Internet background noise and scanner identification.
- **OTX (AlienVault)** — Open Threat Exchange pulses and indicators.
- **Shodan** — Internet-facing device details and open ports.
- **Smart Caching** — SQLite-backed caching with configurable TTL to preserve API quotas.
- **Bulk Reverse DNS** — Parallel rDNS resolution for all public IPs with 7-day SQLite cache.
- **WHOIS Lookup** — on-demand WHOIS dialog for any listed IP, via row-click or an explicit selectbox + button.

### Case Management System
- Create, track, and close investigation cases.
- Store IOCs (IP, Domain, Hash, JA3, URL) with severity and context.
- Persist ATT&CK hypotheses and capture-quality metrics with each analysis.
- Replace stale IOC rows cleanly when an existing analysis is re-saved.
- Investigation notes, tag-based organization, and search.

### Professional PDF Export
- Multi-page PDF reports with executive summary, key findings, technical analysis, and recommendations.
- **Self-consistent section registry** — section numbering and the table of contents are generated from one registry, so they always agree; LLM-authored headings are demoted below section level.
- **Risk Matrix & IOC Summary** — rendered as real tables in the PDF, not prose.
- **Embedded dashboard charts** — protocol distribution, top talkers, flow timeline, network graph, world map — embedded as SVG for static handoff.
- **Timezone-aware timestamps** plus configurable TLP classification and analyst metadata.

### Export Formats
- **CSV / JSON** — Export any data table with CSV injection protection.
- **STIX 2.0/2.1** — Export indicators in standard STIX format.
- **ATT&CK Navigator** — Export technique mappings for MITRE ATT&CK Navigator.
- **CEF (ArcSight)** — SIEM-ingestible events from correlations, beacons, DNS, and IOCs.

---

## Integrations API

PCAP Hunter ships a FastAPI-based REST API alongside the production React workbench so SOAR
platforms, SIEM systems, and custom scripts can submit PCAPs, poll job progress,
retrieve cases/PDF reports, and pull IOC feeds (JSON / CSV / STIX 2.1)
programmatically. It shares the pipeline, SQLite case database and configuration
with the workbench. Manage database-backed integration keys (`phk_`) through
authenticated admin endpoints such as `POST /api/v1/admin/keys`. The workbench’s
**Settings → API access** displays status.
Headless results include capture quality and ATT&CK hypotheses. IOC feeds
include technique IDs from contributing analyses. Uploads are streamed and
validated before queueing. Failed submissions roll back their provisional
files and case. A queued job that later fails to save evidence reports
`evidence_persistence_failed`.

```bash
make run-api  # host development on :8000 with in-process parsing
make smoke-api   # end-to-end smoke test against the local API
```

> Endpoint reference, authentication, curl examples, and SIEM integration guides:
> **[docs/API.md](docs/API.md)** and **[docs/api/README.md](docs/api/README.md)**

---

## Architecture

```
app/
├── agents/          # Case-scoped agent routes, local stdio MCP adapter, trusted launcher, spool
├── analysis/        # Correlation, flow analysis, narration, capture visibility
├── api/             # FastAPI integrations API (REST endpoints, auth, key mgmt, GC)
│   ├── routers/     # health, pcaps, jobs, cases, iocs, admin
│   ├── key_auth.py  # DB + env-var authentication pipeline
│   ├── key_repository.py  # SQLite API key store
│   ├── rate_limiter.py    # Sliding-window per-key rate limiter
│   └── queue.py     # Compatibility import for the former API worker module
├── contracts/       # Versioned persistence blobs, analysis/TLS/UI Pydantic wire contracts
├── database/        # SQLite connection helper, user_version migrations and dedicated stores
├── detectors/       # Finding registry and analysis profiles
├── llm/             # LLM client, multi-provider dispatch (providers.py), subscription CLI/bridge
├── pipeline/        # 10-stage analysis pipeline
│   ├── runner.py    # Headless orchestrator (parallel stages, per-run dirs, deadlines)
│   ├── beacon.py    # C2 beaconing detection (flow + connection level)
│   ├── carve.py     # HTTP payload carving (capped, SHA256-deduped, wrapped .carved.gz)
│   ├── dns_analysis.py  # DGA, tunneling, fast flux
│   ├── geoip.py     # GeoIP resolution
│   ├── ja3.py       # JA3/JA3S fingerprinting & persisted session evidence
│   ├── batch.py     # Multi-PCAP batch processing & correlation
│   ├── osint.py     # OSINT provider queries (parallel, bounded retries & circuit breaker)
│   ├── osint_cache.py   # SQLite OSINT caching layer
│   ├── rdns_cache.py    # SQLite reverse-DNS caching layer (bounded top-N & timeout breaker)
│   ├── tls_certs.py # Certificate validation
│   └── yara_scan.py # YARA rule scanning (bounded time budget)
├── reports/         # PDF report generation (WeasyPrint + SVG charts, charts.py & colors.py)
├── security/        # Egress policy, parser env/rlimit isolation, OPSEC hardening & sanitization
├── services/        # Shared jobs, isolated capture execution, analysis saves, settings, paths and lineage
├── threat_intel/    # MITRE ATT&CK mapping
├── web/             # Production FastAPI UI service, optional launch token, React static assets
├── ui/              # Optional legacy Streamlit interface (`pip install -e '.[legacy]'`)
├── utils/           # Export, GeoIP, config, binary discovery, retention, CEF, STIX
├── cli.py           # Packaged `pcap-hunter` CLI entry point
├── config.py        # Application defaults
└── main.py          # Optional legacy Streamlit entry point (`make run`)

web/
├── src/             # React 19 workbench, linked filters, maps, privacy mode, generated .d.ts
├── worker/          # Frontend worker entry point
└── vite.config.mjs  # Production frontend build
```

### Analysis Pipeline (10 Stages)

1. **Packet Counting** — Fast preliminary count via Capinfos, with TShark as a fallback
2. **Packet Parsing** — Deep inspection up to 200,000 packets (configurable)
3. **Zeek Processing** — Automated Zeek execution and log parsing
4. **DNS Analysis** — DGA, tunneling, fast flux, NXDOMAIN, query velocity
5. **TLS Certificate Analysis** — Chain validation, self-signed/expired detection
6. **Beaconing Ranking** — Temporal pattern analysis for C2 detection
7. **HTTP Carving** — Payload extraction with SHA256 hashing
8. **YARA Scanning** — Rule-based file scanning
9. **OSINT Enrichment** — Multi-provider reputation lookup
10. **LLM Report Generation** — AI-powered threat synthesis

Stages 2–3 (TShark field parsing, Zeek) run in parallel; after that parse join, stages 4–7
(DNS, TLS, beaconing, carving) can run concurrently. TLS uses Zeek certificate
evidence when sufficient. If TLS needs deep extraction and HTTP carving also
runs, they share one TShark capture read. Each capture has its own scratch
space. Isolated parsing returns bounded Zeek samples, JA3/JA3S evidence and
wrapped carved files. Full Zeek logs are temporary.

---

## Installation

### Option A — Docker (recommended)

The canonical build-and-verify path. The image bakes in tshark, zeek, the
WeasyPrint libraries, and all Python runtime deps —
nothing to install on the host but Docker itself.

**Want to skip compiling Zeek and TShark locally?** Pull a signed, multi-arch
(`linux/amd64` + `linux/arm64`) release image from GHCR with SLSA provenance and
CycloneDX SBOM attestations: see **[Install the prebuilt PCAP Hunter image](docs/install-prebuilt-image.md)**.

To build and run from source:

```bash
git clone https://github.com/ninedter/pcap-hunter.git
cd pcap-hunter
make docker-up        # build + start the v3 workbench → http://localhost:8501
make docker-verify    # format + lint + full test suite INSIDE the image
make docker-down      # stop compose services
```

Compose notes:

- `./data` is mounted into the services, so PCAPs, carved files, saved Zeek
  previews, and the case database live on the host. Put YARA rules under `./data/yara_rules`.
  Set `PCAP_HUNTER_DATA_BIND` to use a different host data directory.
- **Linux bind-mount ownership:** the container runs as unprivileged `uid 1000`
  (`gid 1000`). On Linux hosts, `./data` (or the directory named by
  `PCAP_HUNTER_DATA_BIND`) must exist and be writable by `uid 1000` before
  starting Compose. If your host UID is not `1000`, run a privileged ownership
  change such as `mkdir -p ./data && sudo chown -R 1000:1000 ./data` (or grant
  equivalent write access to `uid 1000` on that bind path).
- **Docker socket group (`DOCKER_GID`):** the jobs service and the agent
  launcher join the Docker socket's group. Compose refuses to start without
  `DOCKER_GID` instead of falling back to the root group. `make docker-up` looks
  the group up from the image, so it needs no setup. `make docker-down` starts
  no container and needs neither the group nor the image.
  Before running `docker compose` yourself, export it: `0` on Docker Desktop,
  or `export DOCKER_GID="$(stat -c '%g' /var/run/docker.sock)"` with Docker
  Engine on Linux. A `.env` file next to `docker-compose.yml` also works.
- The workbench (`POST /api/ui/uploads`) and Integrations API capture upload
  (`POST /api/v1/pcaps`) stream multipart request chunks **directly** into
  destination files under `./data/api_uploads` by default (`/app/data/api_uploads`
  in Compose). To override the destination, follow the
  [Compose upload directory example](#customize-the-compose-upload-directory).
  These routes need free space at the destination (`./data` or
  `PCAP_HUNTER_DATA_BIND` with the default upload directory). Case-scoped
  agent submissions (`POST /api/v1/agent/captures`) first parse the multipart
  request through Starlette. Small uploads stay in memory and larger ones
  spool to `TMPDIR` (`/app/upload-tmp` in Compose), so leave space in
  `pcap-hunter-upload-tmp` for agent uploads and tool scratch files. The copy
  into the upload directory is capped at the smaller of
  `PCAP_HUNTER_API_MAX_PCAP_BYTES` and 100 MiB. The preceding spool can exceed
  that cap. If limits, magic-byte validation, or queueing
  fail, any files created for that batch are removed. The workbench accepts up
  to 2 GiB per file by default, 5 GiB per batch, and 50 files.
- Compose sets `PCAP_HUNTER_PRESERVE_SAVED_DATA=1` to disable automatic expiry
  of **saved cases** in the Integrations API's hourly GC only. It does **not**
  preserve raw per-run Zeek log directories, raw uploads, or carved files on
  disk: persisted case evidence (analysis metadata, Zeek display samples,
  JA3/JA3S records, correlations, timelines, and IOCs) stays in SQLite so
  reopened analyses and refreshed reports do not depend on raw Zeek logs, while
  isolated parser jobs discard full Zeek logs with their scratch storage.
  A Zeek-enabled host run prunes its own output directories after 7 days.
  Carved run directories older than 30 days are pruned on the next carve run
  (and by API GC). Legacy loose files are outside
  run-directory pruning; paths to removed carved files no longer resolve. Note
  also that the hourly retention sweep runs only inside `pcap-hunter-api` — a
  UI-only deployment has no hourly cleanup of old uploads, cached PDFs, or
  finished jobs.
- API keys saved in the UI persist in the `pcap-hunter-home` volume, encrypted
  with a random key in the separate `pcap-hunter-config-keys` volume. On first
  start after upgrading, the application copies an existing key from the home
  volume, verifies it can decrypt saved credentials, then removes the old copy.
  The pinned `hostname:` still supports migration of older machine-derived
  ciphertext. Before backing up or restoring, suspend submissions. Keep
  `pcap-hunter-api` and `pcap-hunter-agent-worker` running until all queued and
  running agent jobs reach `done`, `failed`, or `cancelled`. The API broker
  saves successful results to SQLite. Check job status through
  `GET /api/v1/agent/jobs/{job_id}` with an agent key that has `jobs:read` for
  the case. Then stop the UI, API, agent launcher, and any other writers. Let
  `pcap-hunter-jobs` drain and stop. Keep the two named volumes together with
  the database and captures on the data bind (`./data` by default). Restore
  all of them before restarting services.
- This release upgrades the cases database from schema v7 to v8. Older builds
  refuse to open v8. Take a backup before upgrading and restore the v7 backup
  to roll back. The v8 database temporarily holds up to four supporting ZIPs
  of up to 33 MiB each. Backups of the database or its WAL can include those
  packet bytes, even after results expire. Protect backups as capture evidence.
- LM Studio running on the host is reachable from the container —
  `LM_BASE_URL` defaults to `http://host.docker.internal:1234/v1`.
- Subscription mode reaches a helper on the host at `http://host.docker.internal:28765`;
  start it with `make subscription-bridge`. See [LLM subscription mode](#llm-subscription-mode).
- A second compose service (`pcap-hunter-api`) serves the Integrations API on
  port 8000 from the same image.

#### Customize the Compose upload directory

Use a Compose override to give the UI and API the same absolute container
path. A shell export or `.env` entry by itself leaves the stock Compose
services on the default. The API uses this directory for cleanup, and the
jobs service reads the absolute path saved with each job.

Save this as `compose.uploads.yml` beside `docker-compose.yml`. The example
reuses the `/app/data` bind mount shared by the UI, API, and jobs service.

```yaml
services:
  pcap-hunter-ui:
    environment:
      PCAP_HUNTER_API_UPLOADS_DIR: /app/data/custom_uploads
  pcap-hunter-api:
    environment:
      PCAP_HUNTER_API_UPLOADS_DIR: /app/data/custom_uploads
```

```bash
docker compose -f docker-compose.yml -f compose.uploads.yml up -d
```

Use both files for subsequent Compose commands. If you choose a path outside
`/app/data`, add a shared mount at that same container path on
`pcap-hunter-ui`, `pcap-hunter-api`, and `pcap-hunter-jobs`. Give UID 1000
write access to the upload directory and keep enough free space for captures.
Include any separate upload mount in the data backup.

### Option B — Standalone install (host development & optional legacy Streamlit UI)

> **This is not the supported production path for the v3 workbench.** **Docker
> (Option A)** — or a [prebuilt GHCR image](docs/install-prebuilt-image.md) — is
> the supported way to run the React workbench shown in the visual tour.
> For host development, use `make run-web` (needs
> Node.js/npm on top of this install; see [Make targets](#make-targets)).
>
> **Streamlit is an optional legacy extra:** the legacy Streamlit UI (`make run`,
> `app/main.py` + `app/ui/`) is outside `requirements-runtime.txt` and the
> production Docker image (`requirements-legacy.txt`). Core PDF/chart generation
> lives in `app/reports/` (`charts.py` and `colors.py`) and does not require
> Streamlit. For a runtime-only Python install, use
> `python3 -m pip install -r requirements-runtime.txt` with the system
> dependencies already installed. The `legacy` extra
> (`pip install -e '.[legacy]'`) adds support for `make run`. Unused runtime packages
> `matplotlib`, `pyshark`, and `scapy` are also removed from runtime
> dependencies — packet parsing invokes `tshark` directly.
>
> **Python:** 3.13 is the supported, tested version — the Docker image, CI and
> the hash-pinned `requirements*.lock` files all target it. The standalone
> developer installer uses the unpinned ranges in `requirements.txt`, which
> includes runtime, development, and legacy dependencies.

All install logic lives in a single cross-platform script
(`scripts/install.py`) that detects your OS and package manager, installs
system binaries and Python packages, then verifies everything.

```bash
git clone https://github.com/ninedter/pcap-hunter.git
cd pcap-hunter
python3 scripts/install.py
make run              # legacy Streamlit UI → http://localhost:8501
```

What it installs per platform:

| Platform | Manager | System packages |
|----------|---------|-----------------|
| macOS | `brew` | `wireshark` (tshark + capinfos), `zeek`, `yara`, and `pango` + `glib` + `cairo` for WeasyPrint PDF export |
| Linux | `apt-get` | `tshark`, `zeek`, `yara`, `libpcap0.8`, and the WeasyPrint runtime libs (`libpango-1.0-0`, `libpangocairo-1.0-0`, `libpangoft2-1.0-0`, `libharfbuzz0b`, `libcairo2`, `libgdk-pixbuf-2.0-0`, `shared-mime-info`, `fonts-dejavu-core`); non-apt distros get manual hints (dnf/pacman) |
| Windows | `winget` → `choco` → `scoop` | Wireshark (winget/choco/scoop), YARA (choco/scoop); Zeek has no native Windows build — the installer points you to WSL2 or Docker |

It then pip-installs `requirements.txt` and runs the dependency checker.

PDF reports embed vector charts as SVG and render them offline with WeasyPrint.

Required Python runtime packages are verified by name (pandas,
numpy, openai, anthropic, requests, cryptography,
plotly, markdown, jinja2, fastapi, uvicorn); `streamlit` (only needed
for the optional `legacy` extra / `make run` UI), `weasyprint`, and
`yara-python` are optional — the app degrades gracefully without
them.

Prefer your platform's usual workflow? These wrappers all delegate to the same
`install.py`:

| Platform | Command |
|----------|---------|
| macOS / Linux | `make install` |
| Windows (PowerShell) | `.\scripts\install.ps1` (bootstraps Python first, then delegates) |
| Any platform | `python3 scripts/install.py` |

### Installer flags

```
python3 scripts/install.py              # full install + verification
python3 scripts/install.py --check-only # just run the dependency checker
python3 scripts/install.py --skip-system # pip only
python3 scripts/install.py --skip-python # system binaries only
python3 scripts/install.py --dry-run    # preview commands without executing
python3 scripts/install.py --yes        # non-interactive (assume yes)
```

### Windows notes

**Zeek has no native Windows build.** Native Windows installs will work for the
tshark pipeline but skip the Zeek protocol-analysis stage. For the complete
pipeline on Windows, use:

- **Docker** (simplest) — `make docker-up`, or `docker compose up --build` with `DOCKER_GID=0` set for Docker Desktop
- **WSL2** — `wsl --install -d Ubuntu`, then run `python3 scripts/install.py` inside Ubuntu

### Verifying your install

```bash
make doctor                              # macOS / Linux
python3 scripts/install.py --check-only  # any OS (including Windows)
```

The app also runs this check at startup and shows a red banner at the top of every
page if any required binary is missing — you'll never get a silently empty dashboard.

---

## Quick Start

```bash
make docker-up   # v3 workbench in Docker (supported path) → http://localhost:8501
```

Open `http://localhost:8501` in your browser. Docker is the supported way to run
the v3 workbench described in this README.

For a shared host or jump box, enable the optional UI launch token in the
`pcap-hunter-ui` service: uncomment `PCAP_HUNTER_UI_AUTH: token` in
`docker-compose.yml` (or set `PCAP_HUNTER_UI_TOKEN` to a chosen secret), then
**recreate** the container with `docker compose up -d pcap-hunter-ui` (do not
use `docker compose restart`, which keeps the old environment). Its startup log
prints a `http://localhost:8501/?token=...` launch URL (or use
`/?token=<your secret>` with `PCAP_HUNTER_UI_TOKEN`). Open that URL through a
local port forward; the token is exchanged for an `HttpOnly`, `SameSite=Strict`
browser cookie and removed from the address bar, after which `/api/ui/*` routes
require the cookie. Exchanging the token does **not** consume it — the launch
URL remains **reusable** while its secret is valid, so keep it private. With
`PCAP_HUNTER_UI_AUTH=token`, the launch token rotates whenever `pcap-hunter-ui`
restarts or is recreated; with `PCAP_HUNTER_UI_TOKEN`, it stays fixed until you
change the env var and recreate the container with
`docker compose up -d pcap-hunter-ui` (the session cookie secret rotates on
every UI restart either way). The default is off for the loopback Docker quick
start.

The token-mode session cookie is shared across ports on the same hostname. Reserve the workbench hostname for trusted services. If you also run untrusted web services, give the workbench a dedicated hostname.

For host development or the optional legacy UI:

```bash
make run      # LEGACY Streamlit interface on a socket-free host, after python3 scripts/install.py
make run-web  # v3 host development with in-process capture parsing
```

---

## Usage Guide

1. **Upload** — In **Analyze → Upload & configure**, drag in one or more `.pcap` / `.pcapng` files or add an allowed container path. Multiple files automatically enable batch correlation.
2. **Configure** — Use **Settings** to choose an LLM provider, home location, OSINT providers, YARA rules, pipeline stages, API access, and retention policy.
3. **Analyze** — Review the run setup and click **Analyze capture**.
4. **Monitor** — Open **Analyze → Run queue** while the durable background process executes Packet Counting > Parsing + Zeek (parallel) > DNS / TLS / Beaconing / Carving (concurrent) > YARA > OSINT > LLM Report. Reloading the page does not discard the job.
5. **Review** — Move from Dashboard and Findings into Evidence, Traffic, MITRE ATT&CK, Threat intelligence, Raw data, Reports, and Cases.
6. **Export** — Download CSV/JSON data, PDF reports, STIX bundles, ATT&CK Navigator layers, or CEF syslog events.

### Running the Jobs Service

Compose runs one `pcap-hunter-jobs` service for both the workbench and Integrations
API. A standalone host server defaults to `PCAP_HUNTER_JOBS_MODE=in-process`, which
runs the same jobs service for that server. When running the workbench and API as
separate host processes, set `PCAP_HUNTER_JOBS_MODE=external` on both and run
`PCAP_HUNTER_JOBS_MODE=external make run-jobs` once from the same checkout. All three processes must use the same
case database, capture paths, and trusted egress settings. Configure runtime
credentials and subscription-bridge access on the jobs process.

Workers default to `PCAP_HUNTER_CAPTURE_EXECUTION=container`. Each workbench or
API capture analysis, including a workbench path submission, gets a disposable
Docker parser container with networking disabled. Compose mounts the Docker
socket on `pcap-hunter-jobs` and on the separate agent launcher. The UI, API
and parser containers have no socket. The jobs service uses the disk-backed
`pcap-hunter-job-input-staging` volume for one snapshot per active capture and
the bounded `pcap-hunter-job-staging` tmpfs volume for parser results. Both are
temporary. Compose requires `DOCKER_GID`, the socket's group; `make docker-up`
sets it (see the Compose notes above). Use Docker Engine API 1.47 or newer with
the default seccomp profile.

A standalone Docker worker needs `PCAP_HUNTER_JOB_IMAGE` set to a trusted local
runtime image and `PCAP_HUNTER_JOB_STAGING` set to an existing private directory
accessible to the local Docker daemon. Set `PCAP_HUNTER_JOB_INPUT_STAGING` to
use a separate input directory. If the parser cannot start, the job fails
without switching to host parsing.

For host development, `make run-web`, `make run-jobs`, `make run-api` and
`make run-api-dev` set `PCAP_HUNTER_CAPTURE_EXECUTION=in-process`. For direct
launches, set it on the jobs process or the server that embeds it. This opt-in
allows a Docker socket only when Python runs natively on macOS or Windows. On
Linux, including in Docker and Podman containers, the worker rejects in-process
parsing when a Docker socket is configured or visible and rechecks before every
parser command. Linux developers can use the default container mode or run
in-process without Docker socket access. In-process mode logs a warning at
startup and for each capture job. The legacy Streamlit analysis path and the
offline `pcap-hunter analyze <capture.pcap>` command require a socket-free
environment. The command writes JSON to stdout and does not save a case.
Install the CLI with `pip install -e .`.

The saved `capture_metrics.egress.capture_execution` receipt identifies
`container` or `in-process` for workbench and API analyses. In-process jobs also
record `capture_metrics.egress.isolation` as `none`, shown in Reports under
**Network egress**. Isolated jobs record the capture snapshot's SHA-256 and byte
count. At the job deadline, the worker stops the parser and can recover valid partial evidence from completed
checkpoints. Abandoned containers and staging directories are reconciled by
deployment and attempt.

The result transfer sizes its row budgets from the requested packet limit,
the capture size, per-flow sample limits, and the Zeek analysis row limit.
Detector rows that fail validation are omitted and counted in the analysis
warnings. A result that exceeds the worker's memory budget can fall back to an
earlier valid checkpoint. Saved analyses retain bounded Zeek previews and derived
JA3 evidence.

If the external service is down, submitted jobs stay in SQLite and show
**Waiting for jobs service** until a worker claims them. On a planned migration
from an older deployment, stop the earlier web and API processes before
starting the new services so their queues can be adopted safely.

### Reviewing and Refreshing Reports

Open **Reports → Full report** to read the same report as the PDF inside the workbench, with **Download PDF** beside it. Open **Reports → AI threat report** to view the saved narrative, evidence-coverage breakdown, and egress receipt. **Refresh** reloads saved state from the backend — it does **not** start a new LLM job. To generate a report with a different LLM provider, model, language, or egress policy, update **Settings → LLM & reports** (and save) before submitting a new analysis run. Deterministic evidence, PDFs, and structured exports remain available without an LLM.

### Data Management

**Settings → Data & retention** displays retained case, analysis, and IOC counts plus retention status; destructive cleanup is intentionally kept out of the browser workbench. For deliberate deletion, use the authenticated `DELETE /api/v1/cases/{case_id}` endpoint on the Integrations API (with a `full`-scope key).

The Integrations API schedules an hourly garbage-collection sweep with separate
retention windows (this hourly sweep runs **only** in the `pcap-hunter-api`
service). A deployment with just the workbench and jobs service has no hourly
cleanup of old uploads, cached PDFs or finished jobs. Saved cases default to forever (`PCAP_HUNTER_CASE_TTL_DAYS=0`); uploaded raw captures
default to 7 days (`PCAP_HUNTER_CAPTURE_TTL_DAYS=7`); carved files default to
30 days (`PCAP_HUNTER_CARVED_TTL_DAYS=30`). Set any window to `0` to keep that
category forever. `PCAP_HUNTER_PRESERVE_SAVED_DATA=1` guards **only**
saved-case expiry in API GC. Raw uploads and carved directories follow their own
schedules. Isolated jobs discard raw Zeek logs at the end of the run.
In-process Zeek runs prune local Zeek directories older than 7 days.
Existing `PCAP_HUNTER_API_PCAP_TTL_DAYS` and `PCAP_HUNTER_API_ARTIFACT_TTL_DAYS`
remain fallbacks when the corresponding new
variable is unset. Cached PDFs and finished jobs retain their existing 30-day
defaults. The same carved TTL also controls pruning when the next carve run
starts, including the legacy fallback and `0` (no pruning). In Compose, set
the same carved TTL on `pcap-hunter-api` and `pcap-hunter-jobs` so hourly
cleanup and per-run pruning use the same value.

---

## Configuration

- Defaults in `app/config.py` (thresholds, paths, URLs)
- Persistent config in `~/.pcap_hunter_config.json` (managed by `ConfigManager`)
- API keys encrypted at rest with a random key file; set
  `PCAP_HUNTER_CONFIG_KEY_FILE` to place it outside the config directory, and
  back up the config and key together
- Environment-variable overrides: `OTX_KEY`, `VT_KEY`, `SHODAN_KEY`, etc.
- LLM defaults: LM Studio at `http://localhost:1234/v1`
- YARA rules: leave the directory blank to use `data/yara_rules/` when present
- The v3 settings API rejects `cfg_zeek_bin` and `cfg_tshark_bin` with HTTP 422;
  parser binaries are discovered by the runtime. The legacy Streamlit UI still
  supports those local path settings.

### Network egress policy and parser boundary

New runs default to **Offline**. The run setup and Settings also offer **Intel only**
(rDNS and OSINT) and **Full** (cloud AI as well). Offline still permits a local
LLM endpoint. The saved analysis records the effective policy and outbound
request counts.

WHOIS/RDAP lookups, legacy OSINT provider tests, model discovery and subscription
checks use the saved policy, then `PCAP_HUNTER_EGRESS_POLICY`, then **Offline**.
**Intel only** permits WHOIS/RDAP, OSINT provider tests and local model probes.
Cloud model discovery and subscription checks require **Full**.

Capture analysis uses `tshark -n`, `ZEEK_DNS_FAKE=1`, a scrubbed parser
environment and resource limits. By default the disposable analysis container
has no network, regardless of the egress policy. Where allowed, PTR, OSINT and
LLM requests run in the trusted jobs service. Agent capture jobs use their
separate offline launcher and never perform enrichment or synthesis. Supporting
PCAP exports use the same jobs service. Each download gets a fresh network-disabled
container for filtering, process redaction and packet recount on a read-only snapshot. [Running the jobs service](#running-the-jobs-service) ·
[Supporting PCAP export](docs/API.md#supporting-pcap-export)

### LLM subscription mode

Anthropic reports can use your Claude subscription. Install Claude Code on the host and sign in.
In **Settings → LLM & reports**, choose **Anthropic** and set **Authentication** to **Subscription**.
Choose a model (such as `opus`, `sonnet` or `fable`) or leave it blank for the CLI default, then press
**Check subscription**.

Codex subscription reports are unavailable until Codex supports a verified tool-free profile.
On codex-cli 0.174.0, `unified_exec` stays enabled even when every listed feature is disabled.
A ChatGPT subscription login still appears in the status check with `ready: false`.

pcap-hunter never reads or stores subscription credentials; the CLI uses its own login (an exported
`CLAUDE_CODE_OAUTH_TOKEN` is passed to the CLI untouched). A CLI signed in with an API key or a
Console / cloud-provider login is refused, so subscription mode never bills an API account. On a
headless host, run `claude setup-token` and export the `CLAUDE_CODE_OAUTH_TOKEN` it sets in the shell
that starts the helper.

- **Docker:** run `make subscription-bridge` on the host. It starts a small helper at `127.0.0.1:28765`
  that runs the CLI for the container. The container reaches it at `http://host.docker.internal:28765`
  (the compose default).
- **Native install:** no helper is needed; the CLI runs locally.
- **Linux Docker:** `host.docker.internal` reaches the helper only if it listens on the Docker bridge
  address: `make subscription-bridge ARGS="--host 172.17.0.1"`. This binds the helper to the Docker bridge
  address instead of loopback; the bearer token is still required.
- **Moved data directory:** if `PCAP_HUNTER_DATA_BIND` moves the data directory, start the helper with
  `make subscription-bridge ARGS="--token-file <data dir>/.subscription-bridge-token"`.

Security model:

- Subscription reports require a verified tool-free CLI. Claude Code runs with an empty tool list
  (`--tools ""`), strict MCP configuration and account connectors disabled. Update and restart the Docker host helper with the app.
- Each run starts in an empty temporary directory, and API-key variables (`ANTHROPIC_API_KEY`,
  `OPENAI_API_KEY`) are stripped, so the run uses the subscription.
- The helper requires a bearer token stored in `data/.subscription-bridge-token` (created automatically,
  mode `0600`). It rejects any request carrying an `Origin` header, so a web page in your browser cannot
  call it.

Environment variables:

- `PCAP_HUNTER_SUBSCRIPTION_BRIDGE_URL` — compose default `http://host.docker.internal:28765`; blank or
  unset runs the CLI locally with no helper.
- `PCAP_HUNTER_SUBSCRIPTION_BRIDGE_TOKEN` and `PCAP_HUNTER_SUBSCRIPTION_BRIDGE_TOKEN_FILE` — token overrides.
- `PCAP_HUNTER_CLAUDE_BIN` and `PCAP_HUNTER_CODEX_BIN` — CLI path overrides.

Check each provider's terms before use:

- Anthropic does not allow third-party apps to offer Claude.ai login, but does not prevent you from signing in to the
  unmodified Claude Code with your own subscription ([legal and compliance](https://code.claude.com/docs/en/legal-and-compliance)).
- OpenAI recommends API keys for automation ([Codex authentication](https://developers.openai.com/codex/auth)).
- Gemini is intentionally not supported: Google's Gemini CLI terms forbid third-party use of its login
  ([terms](https://github.com/google-gemini/gemini-cli/blob/main/docs/resources/tos-privacy.md)).

### Key Thresholds

| Setting | Default | Purpose |
|---------|---------|---------|
| DGA entropy | 4.0 bits | Shannon entropy threshold for DGA detection |
| Fast flux | 10+ IPs | Minimum distinct IPs per domain |
| Flow asymmetry | 10:1 + ≥1 MB | Exfil candidate threshold |
| C2 common ports | 4444, 5555, 6666, 7777, 8888, 9999, 1337, 31337 | Port-anomaly match list |
| TShark field-parse limit | 200,000 packets | Deep-parse cap |
| Flow sample cap | 5,000 per flow | Sampled timestamps/lengths (true totals kept exact) |
| Carved run-dir retention | 30 days | Expired `data/carved/` run dirs are pruned on the next carve run; `PCAP_HUNTER_CARVED_TTL_DAYS` overrides legacy `PCAP_HUNTER_API_ARTIFACT_TTL_DAYS` (`0` keeps them) |
| Host Zeek run-dir retention | 7 days | The next in-process Zeek run prunes expired local directories. Isolated jobs discard full logs at the end of each run. |
| Subprocess timeouts | zeek 600 s; count 120 s; carve / TLS extract 300 s | Bounded external tool calls |

---

## Development

### Pre-commit gate — `make verify`

```bash
make verify     # format check + lint + full test suite
```

The gate runs Ruff format and lint, mypy on `app/pipeline` and `app/api`
with configured exclusions, and the full Python suite with a 66% coverage
floor. The frontend lives in `web/`. The required CI check combines `quick`
(lint, types, locks, docs and frontend checks) and `python-fast` (Python and API
contracts). The separate native amd64 and arm64 jobs verify and scan the
container. For build-backed verification, use `make docker-verify`, which
builds and runs the Dockerfile's `test` stage.

### Container security maintenance

The runtime uses signed packages from the public Wolfi repository. Debian is
used only in the isolated Node build stage; its operating system is
not copied into the runtime. TShark 5.0.0 and Zeek 9.0.1 LTS are compiled from
checksum-pinned upstream sources. Native versions, source URLs and hashes are in
[`docker/native-components.json`](docker/native-components.json).

The image build checks TShark's linkage to the patched system XML library,
component minimum versions and removed package families with
`docker/verify_runtime.py`. Runtime Python/test/build dependencies
have separate hash locks. Compilers and test dependencies stay outside runtime.

CI scans the resolved runtime and retains a full scan, SBOM and native component
manifest. All HIGH and CRITICAL matches, including unfixed matches, fail the
native platform jobs and block release publication. The required PR check
`test` depends only on `quick` and `python-fast`. Wolfi is a rolling
container distribution, so rebuild and rescan before each release. A successful
scan covers known advisories in its feeds, not every possible vulnerability.
First native builds can take tens of minutes; BuildKit retains Zeek objects
across interrupted builds. Local Docker instructions and the agent trust
boundary are described in the agent guide. The jobs service and agent launcher
have Docker administration access even with a read-only socket mount. Parser
containers share the host kernel. [Agent guide](docs/AGENT_USAGE.md)

### Make targets

| Target | What it does |
|--------|--------------|
| `make install` | Full install (system + python) + verification |
| `make install-system` / `make install-python` | System binaries only / Python packages only |
| `make check-deps` / `make doctor` | Verify all dependencies are present |
| `make run` | Start the **legacy Streamlit** interface (checks deps first) |
| `make web-build` | `npm ci` + `npm run build:web`, then copy `web/dist/client/` into `app/web/static/` (what the Dockerfile does) |
| `make run-web` | `web-build`, then serve the v3 workbench with `uvicorn app.web.app:create_app --factory` on `127.0.0.1:8501` (development) |
| `make test` | Run the test suite with coverage |
| `make test-pdf` | Focused PDF + charts test suite |
| `make verify` | Pre-commit gate: format + lint + full tests |
| `make lint` / `make format` | Ruff check plus scoped mypy / Ruff format |
| `make clean` | Remove caches |
| `make docker-build` | Build the runtime image (`pcap-hunter:latest`) |
| `make docker-up` | Build + start the v3 workbench container on :8501 (supported path) |
| `make docker-down` | Stop compose services |
| `make docker-verify` | Format + lint + full tests inside the image |
| `make run-api` / `make run-api-dev` | Start the Integrations API on :8000 (dev adds --reload) |
| `make run-jobs` | Run the shared jobs service for servers using external jobs mode |
| `make smoke-api` | End-to-end smoke test against the local API |
| `make subscription-bridge` | Run the host helper that lets the Docker workbench use your signed-in Claude Code subscription |
| `make lock` | Recompile the three hash-pinned lock files with `uv` |
| `make lock-check` | Recompile into a scratch copy and fail on any difference |
| `make fix-permissions` | Grant macOS BPF capture permissions |

### Dependency locks

Container builds install only from three hash-pinned locks compiled by
[`uv`](https://docs.astral.sh/uv/) for Python 3.13:

| Lock | Compiled from | Used by |
|------|---------------|---------|
| `requirements.lock` | `requirements-runtime.txt` | runtime image |
| `requirements-test.lock` | `requirements-runtime.txt` + `requirements-dev.txt` + `requirements-legacy.txt` | test image, CI quick checks (Ruff) |
| `requirements-build.lock` | `requirements-build.txt` | build tools and hash-pinned uv for CI lock checks |

```bash
make lock         # after editing a requirements-*.txt range: recompile all three
make lock-check   # exit 1 if the committed locks differ from a fresh compile
```

Both need `uv` on `PATH`. `uv` keeps the versions already pinned in a lock
unless the input ranges no longer allow them, so `make lock` gives a minimal
diff; to deliberately move one package, run the command from the lock's header
with `--upgrade-package <name>` added. Changing a lock is a build-shaped change —
verify it with `make docker-verify`. `make lock-check` works in `tmp/lock-check/`
(gitignored) and never touches the committed files.

### Regenerating doc screenshots

The current README tour is captured from the real Docker-hosted React workbench
with documentation privacy mode enabled. That mode replaces IP addresses,
hostnames, case details, capture filenames, secrets, email addresses, local paths,
and precise locations in the application before pixels are captured.

```bash
DOCS_DATA="$(mktemp -d)"
cp tests/fixtures/e2e_small.pcap "$DOCS_DATA/e2e_small.pcap"
# On Linux, mktemp -d defaults to mode 0700; grant container uid 1000 access
# (e.g. `sudo chown -R 1000:1000 "$DOCS_DATA"` or `chmod 0777 "$DOCS_DATA"` on a private temp dir):
sudo chown -R 1000:1000 "$DOCS_DATA"
PCAP_HUNTER_DATA_BIND="$DOCS_DATA" make docker-up
# Capture each visual-tour route with ?privacy=1 at 1440 × 1000.
```

The isolated bind prevents local cases, keys, cache entries, or prior captures
from appearing in the documentation. Verify every file in
`docs/images/workbench-v3/` visually and run the repository's sensitive-value
checks before committing it. `scripts/capture_screenshots.py` remains available
for the legacy Streamlit user-manual image set.

### Testing discipline

PCAP Hunter uses **production-shape test data**, not simplified inputs. See `tests/test_pdf_integration.py` for the canonical pattern — real `CorrelationSignal` dataclasses, real pandas DataFrames, and the nested dict shapes the pipeline actually produces. When adding a new PDF section or chart, extend the corresponding integration test.

---

## Documentation

- **[v3 Workbench Manual (English)](docs/en/workbench-manual.md)** — end-user guide for the React workbench
- **[v3 工作台使用手冊 (Traditional Chinese)](docs/zh-TW/workbench-manual.md)** — 繁體中文工作台使用手冊
- **[Install the Prebuilt Image (English)](docs/install-prebuilt-image.md)** · **[預先建置映像檔安裝指南 (繁體中文)](docs/zh-TW/install-prebuilt-image.md)** — pull and verify multi-arch GHCR releases
- **[Integrations API Reference](docs/API.md)** — OpenAPI-generated route/schema reference, authentication, configuration
- **[API Integration Guides](docs/api/README.md)** — SIEM / SOAR integration recipes
- **[Agent Usage & MCP Setup](docs/AGENT_USAGE.md)** · **[代理程式操作說明 (繁體中文)](docs/zh-TW/AGENT_USAGE.md)** — case-scoped credentials and local stdio MCP
- **[Legacy Streamlit User Manual (English)](docs/en/USER_MANUAL.md)** · **[舊版使用手冊 (繁體中文)](docs/zh-TW/USER_MANUAL.md)** — optional legacy `make run` interface
- **[中文說明 (Traditional Chinese README)](docs/zh-TW/README.md)** — 繁體中文版 README

---

## License

[MIT License](LICENSE) — see file for details.

### Agent threat hunting access

Use **Settings → Agent access** to create an expiring credential limited to selected cases and actions. Agents can query the complete saved evidence/flow inventory, cite immutable snapshots, submit captures to an isolated offline worker, and append reviewable investigation drafts. Agent credentials cannot administer keys, change settings, delete cases, or choose external model endpoints.

The local stdio MCP adapter uses the official SDK and the same authenticated API. See [Agent usage and setup](docs/AGENT_USAGE.md), [繁體中文操作說明](docs/zh-TW/AGENT_USAGE.md), and the [implementation/release plan](docs/AGENTIC_RELEASE_PLAN.md). Keep the workbench and API on loopback. The compose deployment preserves saved data and separates offline agent parsing from application credentials.
