# PCAP Hunter v3 Workbench Manual

> [繁體中文](../zh-TW/workbench-manual.md) · The [Streamlit manual](USER_MANUAL.md) describes the legacy `make run` interface.

The v3 workbench is the React interface served on port 8501. Its main areas are **Analyze**, **Dashboard**, **Findings**, **Investigate**, **Reports**, **Cases**, and **Settings**. Packet analysis and saved evidence work completely offline without an LLM or OSINT key. Treat every detector result as a lead to verify against its source traffic.

## Start the workbench

From the repository root, use Docker for the supported installation. It includes the tested Zeek, TShark, Python, Chrome Headless Shell, and PDF dependencies. To pull a published multi-arch image without building locally, follow [Install the prebuilt image](../install-prebuilt-image.md).

```bash
make docker-up
# Open http://localhost:8501
```

Docker Compose binds the workbench (`http://localhost:8501`) and the separate Integrations API (`http://localhost:8000`) to local loopback.

- **Data directory:** `./data` is mounted at `/app/data`; set `PCAP_HUNTER_DATA_BIND` before starting if you use another host data directory. On Linux hosts, ensure `./data` (or the bound directory) is writable by container `uid 1000` (for example `chown -R 1000:1000 ./data`).
- **Saved configuration and key volume:** Saved settings live in `pcap-hunter-home`; their random Fernet encryption key lives in the separate `pcap-hunter-config-keys` volume (`PCAP_HUNTER_CONFIG_KEY_FILE=/home/runner/.pcap-hunter-keys/config.key`). On the first start after upgrading from an older release, PCAP Hunter copies any existing key from the home volume, verifies it can decrypt stored credentials, and removes the old copy. **Stop both the UI and API services and back up both volumes together**; restoring configuration without its matching key makes stored API credentials unreadable. Also back up `./data` for cases and captures.
- **Stop services:** `make docker-down`.

### Optional UI launch token (shared hosts and jump boxes)

By default, the loopback-bound workbench does not require login. On a shared host or jump box, enable the optional Jupyter-style launch token on `pcap-hunter-ui`:

1. Uncomment `PCAP_HUNTER_UI_AUTH: token` in `docker-compose.yml` and restart `pcap-hunter-ui` (or set `PCAP_HUNTER_UI_TOKEN` to a chosen secret).
2. Read the one-time `http://localhost:8501/?token=...` launch URL printed in the UI container's startup log (or open `/?token=<your secret>` when using `PCAP_HUNTER_UI_TOKEN`).
3. Open that URL through your local port forward. The server exchanges the token for an `HttpOnly`, `SameSite=Strict` browser cookie and strips the token from the address bar; `/api/ui/*` routes then require that cookie. Keep the launch URL private.

For host development with Python 3.13, the application dependencies, Node.js/npm, and native tools installed, use `make run-web`. It builds and serves the same React workbench at `127.0.0.1:8501`. `make run` starts the legacy Streamlit UI (an optional extra outside the runtime image). See the [README installation guide](../../README.md#installation) for setup details.

## First run with the bundled capture

The repository includes a small, fully synthetic sample at [`tests/fixtures/e2e_small.pcap`](../../tests/fixtures/e2e_small.pcap). It has example DNS, HTTP, short TCP sessions, and periodic UDP traffic; it has no TLS handshake. The sample is a file in your checkout, **not** a path inside the runtime Docker image.

1. Open **Analyze → Upload & configure** and choose that file from your computer. The file picker can read the checkout even though the Docker container cannot.
2. Keep the default **Offline** network policy and turn off **Generate AI threat report** for a first run without a model. No OSINT keys are needed for local packet analysis; skipped enrichment appears clearly as a policy/coverage note.
3. Select **Analyze capture**. The workbench opens **Run queue** and shows each job's stage, progress, and any failure. You can reload the page or return later; the background job and completed case are saved independently of the browser.
4. When it finishes, select **Review findings**, then inspect **Dashboard**, **Investigate → Evidence**, **Traffic**, and **Cases**. Expected empty TLS or enrichment sections are normal for this synthetic file; do not read them as a clean verdict for other captures.

![Analyze upload and run setup in the v3 workbench](../images/workbench-v3/01-analyze.png)

## Add captures

Drag `.pcap` or `.pcapng` files onto **Analyze**, or use its file picker.

- **Streaming uploads and limits:** The workbench queries the server for active upload limits — by default **2 GiB per file** (`PCAP_HUNTER_API_MAX_PCAP_BYTES`), **50 nonempty files**, and **5 GiB per batch** (`UPLOAD_MAX_BATCH_BYTES`). Oversized requests are rejected early via `Content-Length` and enforced again while streaming in bounded chunks. In Docker, multipart uploads spool in the disk-backed named volume `pcap-hunter-upload-tmp` (`TMPDIR=/app/upload-tmp`, separate from the 1 GiB `/tmp` tmpfs and from `./data`). Allow free space for both the spool file and the saved copy during intake.
- **Validation and rollback:** Each file is checked for valid `.pcap`/`.pcapng` magic bytes; if a batch fails validation, already-written files from that batch are removed. Multiple files create one batch case with a job for each capture; only completed jobs contribute results when a batch finishes with problems.
- **Container paths:** Alternatively, type a **container path** and select **Add path**. In the standard Docker setup, place a capture under the mounted `./data` directory and use its `/app/data/...` path; the server accepts only readable PCAP/PCAPNG files in its allowed capture directories. Uploads and paths must be submitted as separate batches. A host path outside the container mount is not a valid container path.

## Configure and run analysis

**Run setup** summarizes the saved profile, network egress policy, active and skipped stages, OSINT limit, and autosave behavior. Select **Edit settings** to change saved defaults, then **Save changes** before starting a run. **Generate AI threat report** controls only the optional narrative stage for that submission.

### Network egress policy

New runs default to **Offline** so analyzing an untrusted capture never discloses capture-derived IPs, domains, or payload content to external DNS, OSINT, or cloud AI services by accident. You can set the default in **Settings** (`cfg_egress_policy`) or override it per submission in **Analyze → Upload & configure**.

| Policy | Reverse DNS (PTR) | OSINT enrichment | Cloud AI / Subscription CLI | Local LLM (loopback / `host.docker.internal` / RFC1918 / ULA) |
| --- | --- | --- | --- | --- |
| **Offline** *(default)* | Skipped | Skipped | Blocked | Allowed |
| **Intel only** | Allowed (bounded) | Allowed | Blocked | Allowed |
| **Full** | Allowed (bounded) | Allowed | Allowed | Allowed |

- **Upgrade notice:** When upgrading from an earlier release that had saved OSINT keys, cloud LLM keys, or cloud subscription mode configured (without a saved `cfg_egress_policy`), the workbench displays a one-time notice reminding you that new runs now default to **Offline** until you select **Intel only** or **Full**.
- **What is skipped and recorded:** Under **Offline**, OSINT enrichment and PTR lookups are skipped; under **Offline** or **Intel only**, cloud LLM report generation (including OpenAI/Anthropic subscription CLIs) is skipped with warning `cloud_llm_blocked_by_egress_policy`. **Run setup**, **Findings**, and **Coverage & gaps** explicitly call out policy-skipped stages rather than showing silent blanks. Every saved analysis records an egress receipt (effective policy, PTR lookup counts, per-provider OSINT request counts, and LLM endpoint class/attempt).
- **Parser boundary:** Every TShark invocation uses `-n` and every Zeek child receives `ZEEK_DNS_FAKE=1` with a scrubbed environment and resource limits (`RLIMIT_AS`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`).

### Packet-depth profiles, job deadlines, and coverage

In **Settings → Analysis pipeline**, **Fast triage** parses the first 50,000 packets, **Balanced** the first 200,000, and **Deep inspection** removes that packet-count limit (`0`). The editable **PyShark packet limit** sets the same parsing depth; it does not promise every other stage will inspect the same subset. Per-flow timestamp/length samples stop at 5,000 while true flow counts and start/end times remain available. More depth costs time and memory.

- **Job deadline and partial results:** Every analysis job runs under a wall-clock budget (`JOB_DEADLINE_SECONDS`, default **1,800 seconds / 30 minutes**). If the deadline expires mid-run, remaining optional stages (such as carving, YARA, OSINT, or LLM synthesis) are skipped cleanly and the partial findings collected so far are persisted with warning `job_deadline`.
- **Stage budgets:** HTTP carving caps extraction at 1,000 files, 100 MiB per file, and 1 GiB total, deduplicates by SHA256, and stores carved payloads wrapped with a gzip header (`.carved.gz`) so raw malware bytes are not left directly executable on disk. YARA enforces a 600-second total scan budget. Reverse DNS is bounded to the top 50 public IPs, 2 seconds per lookup, 10 seconds total, with a circuit breaker after 3 consecutive timeouts.
- **Coverage reporting:** In **Run queue**, a failed or cancelled capture shows its reason. For a completed run, **Investigate → MITRE ATT&CK → Coverage & gaps** distinguishes recorded, policy-skipped, timed-out, and missing stages. A partial packet parse or skipped stage limits what a negative result can mean.

## Pipeline stages

The queue displays these ten stages. Packet parsing and Zeek run in parallel after counting; DNS, TLS, beaconing, and carving can run concurrently after their inputs are ready. A stage may be skipped or warned about when a policy, deadline, tool, data source, rule set, key, or model prevents it.

| Stage | Main output to inspect |
| --- | --- |
| Packet counting | Capture packet total and baseline for progress/coverage. |
| Packet parsing | Flows, endpoints, protocols, packet timing, and bounded replay samples. |
| Zeek processing | Core logs (`conn.log`, `dns.log`, `http.log`, `ssl.log`) plus optional `files.log`, `notice.log`, `weird.log`, and `x509.log`; surfaces Zeek `notice.log` alerts, `http.log` anomalies (IP-literal `Host`, rare User-Agents, periodic POST URIs, cleartext Basic auth), `files.log` file hashes, and persisted JA3/JA3S evidence. |
| DNS analysis | Queried domains and signals such as DGA, tunneling, and fast flux. |
| TLS certificates | Certificate metadata and validation alerts when TLS handshakes are present. |
| Beaconing | Ranked periodic-traffic candidates (flow- and connection-level); timing alone is not proof of command and control. |
| HTTP carving | Extracted HTTP bodies (stored wrapped as `.carved.gz`) and their SHA256 hashes when applicable. |
| YARA scanning | Rule matches on carved files when rules and files are available. |
| OSINT enrichment | Provider results for eligible indicators when enabled by egress policy and configured keys. |
| LLM report | Optional narrative based on sanitized analysis evidence (local LLM allowed offline; cloud LLM requires **Full** policy). |

## Review results

### Dashboard and Findings

**Findings** shows the current risk summary, stage count, policy-skipped stage notes, and links into coverage, enrichment, traffic, and the saved report. **Dashboard** shows capture scope, risk and detector status, an aggregated world flow map, protocol/endpoint rankings, top IP/domain views, and flow, topology, timeline, and profiling charts. Cross-indicator correlations (including IPv6, JA3, fast-flux, TLS, YARA, and DNS signals) and the attack timeline are persisted with every saved analysis so Dashboard, Findings, and PDF reports agree.

Map and chart selections can filter linked views; clear the filter to return to the full visual summary. Capture-file size, parsed flow bytes, and replay-sample lengths are different measures and are labeled separately. Dashboard chart and summary downloads are JSON data, not packet exports.

### Evidence, traffic, and threat intelligence

In **Investigate**, choose **Saved analysis** to inspect an older completed run; the default is the latest. **Evidence** searches the complete *saved* inventory by exact indicator value and type (including IPs, domains, URLs, JA3 fingerprints, and file hashes from carved payloads and Zeek `files.log`), with 100 records per page, total match counts, next/previous pages, and record details. **Raw data** provides the saved flow inventory, Zeek log samples (including `notice.log`, `http.log`, and `files.log`), and persisted JA3/JA3S records with exact source-IP and protocol filters. Because JA3 evidence is saved inside the analysis record, reopened analyses keep full JA3 context even after expired per-run Zeek directories are pruned. The complete saved inventory can still reflect a partial packet parse; a no-match result does not prove absence from the original capture.

**Traffic** shows all-capture parsed protocol bytes beside a bounded replay of retained packet samples. Filter replay by IP, protocol, time range, or private-address exclusion; play, pause, step, and inspect events. The sample and truncation labels explain why replay totals can differ from capture totals. **Threat intel** shows configured provider status separately from observed-only or enriched IOC rows. Select an IP or domain for a WHOIS/RDAP lookup; that interactive lookup itself may use the network.

### ATT&CK hypotheses and notes

**MITRE ATT&CK → Findings** lists network-derived technique hypotheses, confidence, and any recorded disposition. Open a row for supporting evidence and limitations; use **Coverage & gaps** to judge missing inputs or policy-skipped stages. The workbench currently **displays** dispositions but has no control to change one. Record your validation, false-positive reasoning, and decision in **Cases → Notes**. Do not treat network evidence alone as proof of endpoint execution.

## Cases and retention

Each Analyze submission creates a case automatically. **Cases** can search cases, create an empty case, open a case's **Analyses**, **Notes**, and **IOCs** tabs, and open a saved analysis in Investigate. Reopen a saved case by selecting it again after a page reload or service restart; the list shows status and severity, but this workbench has no close/reopen-status editor. Notes are saved to the case. The case IOCs tab shows the active analysis's loaded rows; use **Investigate → Evidence** for the complete saved inventory.

### Retention TTLs and `PCAP_HUNTER_PRESERVE_SAVED_DATA`

**Settings → Data & retention** displays retained counts and does not delete data. The Integrations API runs an hourly cleanup with three independent TTLs (set any window to `0` to keep that category indefinitely):

| Category | Environment variable | Default | Notes |
| --- | --- | --- | --- |
| Saved cases | `PCAP_HUNTER_CASE_TTL_DAYS` | `0` (forever) | Also protected by `PCAP_HUNTER_PRESERVE_SAVED_DATA=1` (set in Compose). |
| Uploaded raw captures | `PCAP_HUNTER_CAPTURE_TTL_DAYS` | `7` days | Falls back to `PCAP_HUNTER_API_PCAP_TTL_DAYS`; active jobs are never deleted. |
| Carved files & run dirs | `PCAP_HUNTER_CARVED_TTL_DAYS` | `30` days | Falls back to `PCAP_HUNTER_API_ARTIFACT_TTL_DAYS`; also pruned on the next carve run. |
| Zeek per-run dirs | *(fixed 7-day window)* | `7` days | Pruned on the next Zeek run even when preserve is enabled; saved JA3 evidence stays in SQLite. |
| Cached PDFs & finished jobs | `PCAP_HUNTER_API_ARTIFACT_TTL_DAYS` / `PCAP_HUNTER_API_JOB_TTL_DAYS` | `30` days | Cached PDFs regenerate on demand. |

In Docker Compose, `PCAP_HUNTER_PRESERVE_SAVED_DATA=1` keeps saved cases even if a case TTL is set, while raw captures and carved payloads still follow their separate TTLs. For deliberate deletion, a full-scope operator can use `DELETE /api/v1/cases/{case_id}` on the authenticated Integrations API; it removes the case, its database rows, and associated capture files (including workbench multi-file uploads), while a running job blocks deletion. See the [case deletion contract](../API.md#case-management) before using it. Agent credentials cannot delete cases.

## Reports and exports

**Reports → AI threat report** displays the saved narrative, if generated, with evidence-coverage and egress labels. External links in rendered reports are defanged and embedded images are replaced with `[image omitted]` so report content cannot trigger outbound browser requests. **Refresh** reloads saved state; it does not start a new LLM job. Without a narrative, deterministic evidence and exports remain available.

- **Download PDF:** Generates or serves a cached case PDF using the **latest analysis in that case**; check the case before downloading if you selected an older analysis in Investigate. The PDF needs the rendering libraries supplied by Docker and includes the persisted correlations, attack timeline, and dashboard charts. Chart rendering runs in an isolated worker with a 60-second total budget (30 seconds per figure); if any chart fails, times out, or lacks a headless browser on a standalone install, the PDF still generates and prints an explicit **chart omission note** stating how many charts were omitted and why.
- **Reports → Exports:** Downloads the saved narrative as Markdown, complete saved evidence plus flows as JSON, and the active evidence inventory (including carved and Zeek `files.log` file hashes) as CSV. Browser evidence export stops above 20 MiB and asks you to narrow the query or use paginated API retrieval.
- **MITRE & API exports:** **Investigate → MITRE ATT&CK → Exports** offers an ATT&CK Navigator layer and technique-evidence JSON. The separate [Integrations API](../API.md#ioc-feed) provides IOC feeds in JSON, CSV, and STIX (including file hashes).

## Configure optional services

### LLMs and reports

In **Settings → LLM & reports**, choose **LM Studio**, **OpenAI**, or **Anthropic**. For LM Studio, start its local server and use the OpenAI-compatible base URL; Docker defaults to `http://host.docker.internal:1234/v1` for a server on the host (allowed even under the **Offline** egress policy). For cloud providers, select **API key**, enter the provider key and model, or use **Load model list**, and set the run or default egress policy to **Full** when you want cloud synthesis. Choose report language and context window, then **Save changes**. Secrets are write-only in the browser, encrypted with the key in `pcap-hunter-config-keys`, and cleared automatically if you change a provider's base URL to a different host without re-entering a key.

For OpenAI or Anthropic, **Subscription** uses your own signed-in `codex` or `claude` CLI (classified as cloud egress — requires the **Full** egress policy). Install and sign in on the host, choose the provider/authentication mode, optionally enter a model, and select **Check subscription**. With Docker, start `make subscription-bridge` on the host first; host development invokes the CLI locally. The bridge uses a protected token and passes sanitized report input to a tool-disabled CLI run. See the [subscription setup and Linux/moved-data options](../../README.md#llm-subscription-mode). The plan's usage limits and provider terms still apply.

### OSINT and YARA

In **Settings → Threat intelligence**, enter keys for any of VirusTotal, AbuseIPDB, GreyNoise, OTX, or Shodan, and choose how many top public IPs to enrich (default 50; `0` means all). Cache can reuse recent results. Save settings and choose **Intel only** or **Full** egress before a new run; enrichment contacts external services, and missing provider coverage is distinct from a clean provider result. **Settings → Tools & YARA** shows Zeek/TShark detection (the v3 settings API rejects manual `cfg_zeek_bin`/`cfg_tshark_bin` overrides with HTTP 422) and sets a directory scanned recursively for `.yar`/`.yara` rules. A rule match needs a carved file and applicable rules.

## API keys and agent access

**Settings → API access** is informational; the React workbench does not create or reveal integration keys. The separate port-8000 service uses bootstrap `PCAP_HUNTER_API_KEY`/`PCAP_HUNTER_FEED_KEY` values or database-backed `phk_` keys managed through its authenticated admin API. The older Streamlit interface has an **API Keys** tab; that tab is not in v3. See [authentication and key management](../API.md#api-key-management). The port-8501 `/api/ui/*` routes are for the local browser, not an integration contract.

**Settings → Agent access** creates a separate, expiring `pha_` credential for selected cases and permissions. Copy it when it is shown once; revoke it there when finished. Agent capture submissions run in isolated offline workers without OSINT or LLM calls. The case-scoped REST API is on port 8000; MCP access is a **local stdio adapter** in the API container, not a remote MCP endpoint. Follow [agent setup, limits, and examples](../AGENT_USAGE.md).

## Troubleshooting

| Symptom | Check and action |
| --- | --- |
| OSINT, rDNS, or cloud AI was skipped after upgrading | New runs default to the **Offline** egress policy. Choose **Intel only** (rDNS + OSINT) or **Full** (adds cloud AI) in **Settings** or per run in **Analyze → Upload & configure**. |
| Prompted for launch token or `/api/ui/*` returns `401` | `PCAP_HUNTER_UI_AUTH=token` or `PCAP_HUNTER_UI_TOKEN` is enabled. Open the one-time `/?token=...` URL printed in the `pcap-hunter-ui` startup logs (or your configured secret) to set the session cookie. |
| Tool check needed; packet or Zeek stage missing | Open **Settings → Tools & YARA**. Use `make doctor` for a host installation, or the supported Docker image with bundled tools. Review **Coverage & gaps** before interpreting findings. |
| Upload rejected | Confirm `.pcap`/`.pcapng`, a nonempty valid capture, server limits (default 2 GiB/file, 5 GiB/batch, 50 files), and free space in both `pcap-hunter-upload-tmp` and `./data`. On Linux, check `./data` ownership (`uid 1000`). For a path submission, use an allowed path visible **inside** the container. |
| Run finishes with `job_deadline` warning | The capture exceeded `JOB_DEADLINE_SECONDS` (default 1,800 s). Partial results are saved; use a smaller packet limit (**Fast triage** / **Balanced**) or raise `JOB_DEADLINE_SECONDS`. |
| Run fails or disk fills | Read the per-file reason in **Analyze → Run queue** and check free space for `./data` (or `PCAP_HUNTER_DATA_BIND`), `pcap-hunter-upload-tmp`, and Docker storage. Export needed case data before any manual cleanup. |
| Saved API keys unreadable after restore | Ensure both `pcap-hunter-home` and `pcap-hunter-config-keys` were backed up and restored together while UI and API were stopped. |
| LLM unavailable | Turn off the optional AI report for a deterministic run. For LM Studio, start its server and verify the Docker host URL; for a cloud key check endpoint/model/key and set egress policy to **Full**; for subscription mode start the host bridge, set **Full** egress, and use **Check subscription**. |
| PDF unavailable or charts omitted | Use the Docker runtime with its PDF libraries and Chrome Headless Shell, or check the host's WeasyPrint/Pango and Chrome/Chromium installation. A PDF with missing charts includes an omission note explaining the count and reason. A case needs a completed saved analysis. |
