# PCAP Hunter v3 Workbench Manual

> [繁體中文](../zh-TW/workbench-manual.md) · The [Streamlit manual](USER_MANUAL.md) describes the legacy `make run` interface.

The v3 workbench is the React interface served on port 8501. Its main areas are **Analyze**, **Dashboard**, **Findings**, **Investigate**, **Reports**, **Cases**, and **Settings**. Packet analysis and saved evidence work without an LLM or OSINT key. Treat a detector result as a lead to verify against its source traffic.

## Start the workbench

From the repository root, use Docker for the supported installation. It includes the tested Zeek, TShark, Python, and PDF dependencies.

```bash
make docker-up
# Open http://localhost:8501
```

Docker Compose binds the workbench and the separate Integrations API (`http://localhost:8000`) to local loopback. It mounts `./data` at `/app/data`; set `PCAP_HUNTER_DATA_BIND` before starting if you use another host data directory. Saved configuration and its encryption key live together in the `pcap-hunter-home` volume. Keep both when backing up or restoring settings. `make docker-down` stops the services.

For host development with Python 3.13, the application dependencies, Node.js/npm, and native tools installed, use `make run-web`. It builds and serves the same React workbench at `127.0.0.1:8501`. `make run` starts the older Streamlit UI. See the [README installation guide](../../README.md#installation) for setup details.

## First run with the bundled capture

The repository includes a small, fully synthetic sample at [`tests/fixtures/e2e_small.pcap`](../../tests/fixtures/e2e_small.pcap). It has example DNS, HTTP, short TCP sessions, and periodic UDP traffic; it has no TLS handshake. The sample is a file in your checkout, **not** a path inside the runtime Docker image.

1. Open **Analyze → Upload & configure** and choose that file from your computer. The file picker can read the checkout even though the Docker container cannot.
2. Turn off **Generate AI threat report** for a first run without a model. No OSINT keys are needed for local packet analysis; unavailable enrichment appears as a coverage gap.
3. Select **Analyze capture**. The workbench opens **Run queue** and shows each job's stage, progress, and any failure. You can reload the page or return later; the background job and completed case are saved independently of the browser.
4. When it finishes, select **Review findings**, then inspect **Dashboard**, **Investigate → Evidence**, **Traffic**, and **Cases**. Expected empty TLS or enrichment sections are normal for this synthetic file; do not read them as a clean verdict for other captures.

![Analyze upload and run setup in the v3 workbench](../images/workbench-v3/01-analyze.png)

## Add captures

Drag `.pcap` or `.pcapng` files onto **Analyze**, or use its file picker. The browser accepts up to 50 nonempty files, 1 GiB per file, and 5 GiB per batch. The server also checks capture format and its configured size limit. Multiple files create one batch case with a job for each capture; only completed jobs contribute results when a batch finishes with problems.

Alternatively, type a **container path** and select **Add path**. In the standard Docker setup, place a capture under the mounted `./data` directory and use its `/app/data/...` path; the server accepts only readable PCAP/PCAPNG files in its allowed capture directories. Uploads and paths must be submitted as separate batches. A host path outside the container mount is not a valid container path.

## Configure and run analysis

**Run setup** summarizes the saved profile, stages, OSINT limit, and autosave behavior. Select **Edit settings** to change a setting, then **Save changes** before starting a run. **Generate AI threat report** controls only the optional narrative stage for that submission. Packet, Zeek, detector, YARA, and OSINT stages are included when their inputs and tools are available.

### Packet-depth profiles and coverage

In **Settings → Analysis pipeline**, **Fast triage** parses the first 50,000 packets, **Balanced** the first 200,000, and **Deep inspection** removes that packet-count limit (`0`). The editable **PyShark packet limit** sets the same parsing depth; it does not promise every other stage will inspect the same subset. Per-flow timestamp/length samples stop at 5,000 while true flow counts and start/end times remain available. More depth costs time and memory. The stage list is informational; this build does not offer individual detector switches.

In **Run queue**, a failed or cancelled capture shows its reason. For a completed run, **Investigate → MITRE ATT&CK → Coverage & gaps** distinguishes recorded, skipped, and missing stages. A partial packet parse or unavailable stage limits what a negative result can mean.

## Pipeline stages

The queue displays these ten stages. Packet parsing and Zeek run in parallel after counting; DNS, TLS, beaconing, and carving can run concurrently after their inputs are ready. A stage may be skipped or warned about when a tool, data source, rule set, key, or model is unavailable.

| Stage | Main output to inspect |
| --- | --- |
| Packet counting | Capture packet total and baseline for progress/coverage. |
| Packet parsing | Flows, endpoints, protocols, packet timing, and bounded replay samples. |
| Zeek processing | Protocol logs and observations used by later detectors. |
| DNS analysis | Queried domains and signals such as DGA, tunneling, and fast flux. |
| TLS certificates | Certificate metadata and validation alerts when TLS handshakes are present. |
| Beaconing | Ranked periodic-traffic candidates; timing alone is not proof of command and control. |
| HTTP carving | Extracted HTTP bodies and their hashes when applicable. |
| YARA scanning | Rule matches on carved files when rules and files are available. |
| OSINT enrichment | Provider results for eligible indicators when configured. |
| LLM report | Optional narrative based on sanitized analysis evidence. |

## Review results

### Dashboard and Findings

**Findings** shows the current risk summary, stage count, and links into coverage, enrichment, traffic, and the saved report. **Dashboard** shows capture scope, risk and detector status, an aggregated world flow map, protocol/endpoint rankings, top IP/domain views, and flow, topology, timeline, and profiling charts. Map and chart selections can filter linked views; clear the filter to return to the full visual summary. Capture-file size, parsed flow bytes, and replay-sample lengths are different measures and are labeled separately. Dashboard chart and summary downloads are JSON data, not packet exports.

### Evidence, traffic, and threat intelligence

In **Investigate**, choose **Saved analysis** to inspect an older completed run; the default is the latest. **Evidence** searches the complete *saved* inventory by exact indicator value and type, with 100 records per page, total match counts, next/previous pages, and record details. **Raw data** provides the saved flow inventory with exact source-IP and protocol filters. The complete saved inventory can still reflect a partial packet parse. A no-match result does not prove absence from the original capture.

**Traffic** shows all-capture parsed protocol bytes beside a bounded replay of retained packet samples. Filter replay by IP, protocol, time range, or private-address exclusion; play, pause, step, and inspect events. The sample and truncation labels explain why replay totals can differ from capture totals. **Threat intel** shows configured provider status separately from observed-only or enriched IOC rows. Select an IP or domain for a WHOIS/RDAP lookup; that lookup itself may use the network.

### ATT&CK hypotheses and notes

**MITRE ATT&CK → Findings** lists network-derived technique hypotheses, confidence, and any recorded disposition. Open a row for supporting evidence and limitations; use **Coverage & gaps** to judge missing inputs. The workbench currently **displays** dispositions but has no control to change one. Record your validation, false-positive reasoning, and decision in **Cases → Notes**. Do not treat network evidence alone as proof of endpoint execution.

## Cases and retention

Each Analyze submission creates a case automatically. **Cases** can search cases, create an empty case, open a case's **Analyses**, **Notes**, and **IOCs** tabs, and open a saved analysis in Investigate. Reopen a saved case by selecting it again after a page reload or service restart; the list shows status and severity, but this workbench has no close/reopen-status editor. Notes are saved to the case. The case IOCs tab shows the active analysis's loaded rows; use **Investigate → Evidence** for the complete saved inventory.

The standard Compose deployment preserves the case database, original captures, reports, settings, Zeek/carve output, and agent evidence in its persistent mounts; **Settings → Data & retention** displays retained counts and does not delete data. Other deployments can configure file/job retention, and cached PDFs can be regenerated. For deliberate deletion, a full-scope operator can use `DELETE /api/v1/cases/{case_id}` on the authenticated Integrations API; it removes the case and associated rows and files, while a running job blocks deletion. See the [case deletion contract](../API.md#case-management) before using it. Agent credentials cannot delete cases.

## Reports and exports

**Reports → AI threat report** displays the saved narrative, if generated, with evidence-coverage labels. **Refresh** reloads saved state; it does not start a new LLM job. Without a narrative, deterministic evidence and exports remain available.

**Download PDF** generates or serves a cached case PDF using the **latest analysis in that case**; check the case before downloading if you selected an older analysis in Investigate. The PDF needs the rendering libraries supplied by Docker. **Reports → Exports** downloads the saved narrative as Markdown, complete saved evidence plus flows as JSON, and the active evidence inventory as CSV. Browser evidence export stops above 20 MiB and asks you to narrow the query or use paginated API retrieval. **Investigate → MITRE ATT&CK → Exports** offers an ATT&CK Navigator layer and technique-evidence JSON. The separate [Integrations API](../API.md#ioc-feed) provides IOC feeds in JSON, CSV, and STIX.

## Configure optional services

### LLMs and reports

In **Settings → LLM & reports**, choose **LM Studio**, **OpenAI**, or **Anthropic**. For LM Studio, start its local server and use the OpenAI-compatible base URL; Docker defaults to `http://host.docker.internal:1234/v1` for a server on the host. For cloud providers, select **API key**, enter the provider key and model, or use **Load model list**. Choose report language and context window, then **Save changes**. Secrets are write-only in the browser and encrypted with the saved configuration.

For OpenAI or Anthropic, **Subscription** uses your own signed-in `codex` or `claude` CLI. Install and sign in on the host, choose the provider/authentication mode, optionally enter a model, and select **Check subscription**. With Docker, start `make subscription-bridge` on the host first; host development invokes the CLI locally. The bridge uses a protected token and passes sanitized report input to a tool-disabled CLI run. See the [subscription setup and Linux/moved-data options](../../README.md#llm-subscription-mode). The plan's usage limits and provider terms still apply.

### OSINT and YARA

In **Settings → Threat intelligence**, enter keys for any of VirusTotal, AbuseIPDB, GreyNoise, OTX, or Shodan, and choose how many top public IPs to enrich (default 50; `0` means all). Cache can reuse recent results. Save settings before a new run; enrichment can contact external services, and missing provider coverage is distinct from a clean provider result. **Settings → Tools & YARA** shows Zeek/TShark detection, accepts binary-path overrides, and sets a directory scanned recursively for `.yar`/`.yara` rules. A rule match needs a carved file and applicable rules.

## API keys and agent access

**Settings → API access** is informational; the React workbench does not create or reveal integration keys. The separate port-8000 service uses bootstrap `PCAP_HUNTER_API_KEY`/`PCAP_HUNTER_FEED_KEY` values or database-backed `phk_` keys managed through its authenticated admin API. The older Streamlit interface has an **API Keys** tab; that tab is not in v3. See [authentication and key management](../API.md#api-key-management). The port-8501 `/api/ui/*` routes are for the local browser, not an integration contract.

**Settings → Agent access** creates a separate, expiring `pha_` credential for selected cases and permissions. Copy it when it is shown once; revoke it there when finished. Agent capture submissions run in isolated offline workers without OSINT or LLM calls. The case-scoped REST API is on port 8000; MCP access is a **local stdio adapter** in the API container, not a remote MCP endpoint. Follow [agent setup, limits, and examples](../AGENT_USAGE.md).

## Troubleshooting

| Symptom | Check and action |
| --- | --- |
| Tool check needed; packet or Zeek stage missing | Open **Settings → Tools & YARA**. Use `make doctor` for a host installation, or the supported Docker image with bundled tools. Confirm the configured binary paths. Review **Coverage & gaps** before interpreting findings. |
| Upload rejected | Confirm `.pcap`/`.pcapng`, a nonempty valid capture, browser limits, and free space under the mounted data directory. For a path submission, use an allowed path visible **inside** the container. |
| Run fails or disk fills | Read the per-file reason in **Analyze → Run queue** and check free space for `./data` (or `PCAP_HUNTER_DATA_BIND`) and Docker storage. Export needed case data before any manual cleanup. |
| LLM unavailable | Turn off the optional AI report for a deterministic run. For LM Studio, start its server and verify the Docker host URL; for a cloud key check endpoint/model/key; for subscription mode start the host bridge and use **Check subscription**. |
| PDF unavailable | Use the Docker runtime with its PDF libraries, or check the host's WeasyPrint/Pango installation. A case needs a completed saved analysis. |

## Changes in this release

**(changing in this release — see CHANGELOG)** Egress policy (offline / intel-only / full, with an offline default), an optional UI launch token, streaming uploads, job deadlines, and retention TTLs are being updated. Check the shipped [CHANGELOG](../../CHANGELOG.md) and current Settings/API behavior before relying on these controls; this manual does not assume their final interface or defaults.
