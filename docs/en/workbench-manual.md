# PCAP Hunter v3 Workbench Manual

> [繁體中文](../zh-TW/workbench-manual.md) · The [Streamlit manual](USER_MANUAL.md) describes the legacy `make run` interface.

The v3 workbench is the React interface served on port 8501. Its left menu lists **Analyze**, **Dashboard**, **Visualizations**, **Findings**, **Investigate**, **Reports**, **Cases**, and **Settings**; [Find your way around](#find-your-way-around) lists their pages. Packet analysis and saved evidence are available offline without an LLM or OSINT key. Treat every detector result as a lead to verify against its source traffic.

## Start the workbench

From the repository root, use Docker for the supported installation. It includes the tested Zeek, TShark, Python, and PDF dependencies. To pull a published multi-arch image without building locally, follow [Install the prebuilt image](../install-prebuilt-image.md).

```bash
make docker-up
# Open http://localhost:8501
```

Docker Compose binds the workbench to local port 8501. `make docker-up` starts the workbench and its jobs service. To also run the Integrations API on local port 8000, start `pcap-hunter-api` separately. [API setup](../API.md#quick-start)

- **Data directory:** `./data` is mounted at `/app/data`; set `PCAP_HUNTER_DATA_BIND` before starting if you use another host data directory. On Linux hosts, ensure the actual bind directory is writable by container `uid 1000` (if your host UID is not 1000, run a privileged ownership change such as `mkdir -p ./data && sudo chown -R 1000:1000 ./data`, or grant equivalent write access for `uid 1000`).
- **Saved configuration and key volume:** Saved settings live in `pcap-hunter-home`; their random Fernet encryption key lives in the separate `pcap-hunter-config-keys` volume (`PCAP_HUNTER_CONFIG_KEY_FILE=/home/runner/.pcap-hunter-keys/config.key`). On the first start after upgrading from an older release, PCAP Hunter copies any existing key from the home volume, verifies it can decrypt stored credentials, and removes the old copy. Before backing up or restoring, suspend submissions. Keep the API broker (`pcap-hunter-api`) and agent launcher (`pcap-hunter-agent-worker`) running until all queued and running agent jobs reach `done`, `failed`, or `cancelled` so the broker can save successful results. Then stop the UI, API, launcher, and any other writers. Let `pcap-hunter-jobs` drain and stop. Keep both volumes together with the database and captures on the data bind (`./data` by default). Restore them before restarting services so saved credentials can be decrypted with their matching key.
- **Database schema upgrade:** The cases database upgrades automatically to schema version 9 (adding per-attempt `jobs.stage_outcomes` on top of earlier migrations, including the short-lived table for isolated export results). Older builds (including schema v8) refuse a v9 database (`UnsupportedSchemaVersion`), so an image-only rollback needs the pre-upgrade backup. Up to four transient supporting ZIPs (33 MiB each) can be written to the database and its WAL. Backups can retain those packet bytes after the downloads expire. Protect backups as capture evidence.
- **Docker access:** Compose requires `DOCKER_GID`, the Docker socket’s group. `make docker-up` sets it; set it yourself before running `docker compose` directly. The jobs service uses the socket to create disposable parsers and needs disk space for one staged copy per active capture. [Jobs service configuration](../../README.md#running-the-jobs-service)
- **Stop services:** `make docker-down`.

### Optional UI launch token (shared hosts and jump boxes)

By default, the loopback-bound workbench does not require login. On a shared host or jump box, enable the optional Jupyter-style launch token on `pcap-hunter-ui`:

1. Uncomment `PCAP_HUNTER_UI_AUTH: token` in `docker-compose.yml` (or set `PCAP_HUNTER_UI_TOKEN` to a chosen secret) and **recreate** the container with `docker compose up -d pcap-hunter-ui`. Do not use `docker compose restart`, which keeps the old container environment.
2. Read the `http://localhost:8501/?token=...` launch URL printed in the UI container's startup log (or open `/?token=<your secret>` when using `PCAP_HUNTER_UI_TOKEN`).
3. Open that URL through your local port forward. The server exchanges the token for an `HttpOnly`, `SameSite=Strict` browser cookie and strips the token from the address bar; `/api/ui/*` routes then require that cookie.
4. **Reuse and rotation:** Exchanging the token does **not** consume it — the launch URL stays **reusable** for as long as its secret remains valid, so keep it private. With `PCAP_HUNTER_UI_AUTH=token`, a fresh launch token is generated on every `pcap-hunter-ui` process start/recreation; with `PCAP_HUNTER_UI_TOKEN`, the launch secret stays fixed until you change the environment variable and recreate the container with `docker compose up -d pcap-hunter-ui` (the internal session cookie secret rotates on every UI restart either way).

The token-mode session cookie is shared across ports on the same hostname. Reserve the workbench hostname for trusted services. If you also run untrusted web services, give the workbench a dedicated hostname.

For host development with Python 3.13, the application dependencies, Node.js/npm, and native tools installed, use `make run-web`. It builds and serves the same React workbench at `127.0.0.1:8501` and explicitly enables capture parsing in the worker process. `make run` starts the legacy Streamlit UI on a socket-free host (an optional `legacy` extra outside `requirements-runtime.txt` and the runtime image; install with `pip install -e '.[legacy]'`). See the [README installation guide](../../README.md#installation) for setup details.

## Find your way around

The left menu lists the sections. **Dashboard**, **Findings**, and **Cases** are single pages. The other sections are split into pages, and every page has its own address, so a refresh, Back and Forward, or a copied link returns to the same view. This manual names a page as **Section → Page**, for example **Investigate → Traffic**.

| Section | Pages and addresses |
| --- | --- |
| **Analyze** | Upload & configure `/analyze/upload` · Run queue `/analyze/run-queue` |
| **Dashboard** | One page: `/dashboard` |
| **Visualizations** | Sankey flow `/visualizations/sankey-flow` · Network graph `/visualizations/network-graph` · Process connections `/visualizations/process-connections` · Packet sizes `/visualizations/packet-sizes` · Inter-arrival times `/visualizations/inter-arrival-times` · Traffic heatmap `/visualizations/traffic-heatmap` · Attack timeline `/visualizations/attack-timeline` |
| **Findings** | One page: `/findings` |
| **Investigate** | Evidence `/investigate/evidence` · Traffic `/investigate/traffic` · MITRE ATT&CK `/investigate/mitre-attack` · Threat intel `/investigate/threat-intel` · Raw data `/investigate/raw-data` |
| **Reports** | Full report `/reports/full-report` · AI threat report `/reports/ai-report` · Exports `/reports/exports` |
| **Cases** | One page: `/cases` |
| **Settings** (foot of the menu) | LLM & reports `/settings/llm` · Threat intelligence `/settings/threat-intelligence` · Analysis pipeline `/settings/analysis-pipeline` · Tools & YARA `/settings/tools-yara` · Map & location `/settings/map-location` · API access `/settings/api-access` · Agent access `/settings/agent-access` · Data & retention `/settings/data-retention` · Runtime logs `/settings/runtime-logs` |

- **Menu:** The section you are in stays open, with the current page highlighted. Select the arrow beside another section to see its pages without leaving the page you are on. Select a section's name to return to the page you last used there in this browser tab, or to its first page. The gear in the header opens Settings the same way. While Settings is open, its menu rows flag any page that needs attention.
- **Narrow screens:** At 820 px wide or less, the menu becomes a row of icons at the top of the window, and the pages of the current section appear as a scrolling row of links at the top of the page.
- **What is kept:** Moving between pages of one section keeps that section's state, such as unsaved Settings changes or the analysis selected in Investigate. A page's own content reloads when you return to it.
- **Tabs that remain:** A case's **Analyses**, **Notes**, and **IOCs**, and the **Findings**, **Coverage & gaps**, and **Exports** views inside **Investigate → MITRE ATT&CK**, are still tabs on their page.
- **Older links:** A link to a Dashboard chart, such as `/dashboard#sankey-flow`, opens its **Visualizations** page; `/dashboard#world-flow-map` and `/dashboard#top-10-analysis` stay on the Dashboard. `/analyze?view=runs` opens **Analyze → Run queue**, and `/investigate`, `/reports`, `/settings`, or `/visualizations` opens that section's first page. A query string in the address, such as `?privacy=1` for privacy view, is kept on every page you open.

## First run with the bundled capture

The repository includes a small, fully synthetic sample at [`tests/fixtures/e2e_small.pcap`](../../tests/fixtures/e2e_small.pcap). It has example DNS, HTTP, short TCP sessions, and periodic UDP traffic; it has no TLS handshake. The sample is a file in your checkout, **not** a path inside the runtime Docker image.

1. Open **Analyze → Upload & configure** and choose that file from your computer. The file picker can read the checkout even though the Docker container cannot.
2. Keep the default **Offline** network policy and turn off **Generate AI threat report** for a first run without a model. No OSINT keys are needed for local packet analysis; skipped enrichment appears clearly as a policy/coverage note.
3. Select **Analyze capture**. The workbench opens **Analyze → Run queue** and shows each job's stage, progress, and any failure. You can reload the page or return later; the background job and completed case are saved independently of the browser.
4. When it finishes, select **Review findings**, then inspect **Dashboard**, the **Visualizations** pages, **Investigate → Evidence**, **Investigate → Traffic**, and **Cases**. Expected empty TLS or enrichment sections are normal for this synthetic file; do not read them as a clean verdict for other captures.

![Analyze upload and run setup in the v3 workbench](../images/workbench-v3/01-analyze-upload.png)

## Add captures

Drag `.pcap` or `.pcapng` files onto **Analyze**, or use its file picker.

- **Streaming uploads and limits:** The workbench queries the server for active upload limits — by default **2 GiB per file** (`PCAP_HUNTER_API_MAX_PCAP_BYTES`), **50 nonempty files**, and **5 GiB per batch** (`UPLOAD_MAX_BATCH_BYTES`). Oversized requests are rejected early via `Content-Length` and enforced again while streaming. Both the workbench (`POST /api/ui/uploads`) and Integrations API capture upload (`POST /api/v1/pcaps`) stream request chunks **directly** into destination files under `./data/api_uploads` by default (`/app/data/api_uploads` in Compose). For a standalone server, set `PCAP_HUNTER_API_UPLOADS_DIR` in its environment. In Compose, use the same path in the UI and API environments and make it available at that path to the jobs service through a shared mount. See the [Compose upload directory example](../../README.md#customize-the-compose-upload-directory). Ensure the destination has enough free space. For `POST /api/v1/agent/captures`, Starlette parses the multipart request first. Small uploads stay in memory and larger ones spool to `TMPDIR` (`/app/upload-tmp` in Compose). The copy to the upload directory is capped at the smaller of `PCAP_HUNTER_API_MAX_PCAP_BYTES` and **100 MiB**. Budget temporary space separately, because the preceding spool can exceed that cap.
- **Validation and rollback:** Each file is checked for valid `.pcap`/`.pcapng` magic bytes; if streaming, size/count validation, magic-byte checking, or job queueing fails, already-written files from that batch are unlinked and any provisional case is removed. Multiple files create one batch case with a job for each capture; only completed jobs contribute results when a batch finishes with problems.
- **Container paths:** Alternatively, type a **container path** and select **Add path**. In the standard Docker setup, place a capture under the mounted `./data` directory and use its `/app/data/...` path; the server accepts only readable PCAP/PCAPNG files in its allowed capture directories. Uploads and paths must be submitted as separate batches. A host path outside the container mount is not a valid container path.

### Capture-host process names

On a Windows, Linux or macOS endpoint with Wireshark 5, list interfaces with `dumpcap -D`, then capture with `dumpcap -i 1 --process-info=basic -w endpoint.pcapng` (substitute the chosen interface number). Upload the file with packet parsing enabled. Open **Investigate → Raw data**, select a saved flow, and use **Processes on capture host → View frames**. From **Investigate → Evidence**, select an IP and follow the protocol link in Related flows. Reading native process records needs TShark 5.0 or later on the analysis host. The Docker image ships TShark 5.0.0; a host install with an older TShark shows no native process records.

One frame can list several local processes. The counts describe frames on which each identity was observed. Permissions and short-lived sockets can leave gaps. PCAP Hunter also reads legacy macOS Darwin process annotations. Ordinary PCAPs and captures taken on another host generally lack this endpoint evidence. The workbench stores names, PIDs and available start times. Full capture command lines, paths and user names are excluded from the process records. Shared supporting packet downloads strip PCAPNG process metadata. The original upload retains the metadata recorded at collection.

In **Findings → Detector findings → By process**, select a capture-host process instance to filter the finding cards. The count follows the selected status. Each card lists the cited frames for that instance and opens them in **Packet lineage**. **Shared only** means the process was one of several candidates on every matching frame for that finding. Select the instance again to clear the process filter.

![Findings, By process: four capture-host process instances with their finding counts, sync-agent · PID 4120 selected so two finding cards show, and Related by process expanded under Periodic network traffic to link it with Outbound traffic asymmetry](../images/workbench-v3/20-findings-by-process.png)

*Taken in normal view from the synthetic `docs-workstation.pcapng` and `docs-server.pcapng` pair, because privacy view hides process identities.*

Select an instance in **By process** and choose **View destinations on map**. The Dashboard shows both directions of its saved flows. Select a destination or an entry under **Other flow endpoints**, then choose **Open matching flows** to inspect that instance and endpoint in **Investigate → Raw data**. A shared candidate can appear on a flow alongside other processes.

Under each matching flow, select a number in **Supporting frames** to see the candidates recorded on that packet and open its single-frame filter in **Packet lineage**. **Only selected process** requires an explicit single-process annotation. **Shared candidates** lists the other recorded candidates. **Exclusivity unknown** means the saved evidence cannot establish whether another process was present.

![Packet lineage for frame #2: two shared process candidates, browser · PID 4388 (selected) and browser · PID 4391, above the tshark single-frame filter with Copy tshark and Download supporting PCAP](../images/workbench-v3/22-investigate-packet-lineage-processes.png)

*Taken in normal view from the synthetic `docs-workstation.pcapng` and `docs-server.pcapng` pair, because privacy view hides process identities.*

On a shared frame, select another name under **Recorded process candidates**. Its related findings show whether any frame names it alone. Select a finding to open its card, select an endpoint to inspect matching flows, or choose **View destinations on map**. Back returns to the candidate on the original frame.

In **Findings → Detector findings**, expand **Related by process** to see another finding involving the same capture-host process. Each side needs a cited frame that records one candidate with the same PID, recorded start time, section and interface. The findings must come from different detector families. Their cited frame numbers and any recorded Zeek connection IDs must be disjoint. Select either set of frame numbers to open **Packet lineage**, or select the related finding title to review its verdict. Shared-candidate frames are listed separately. The links use retained evidence and are hidden in privacy view. If an older analysis shows a reanalysis prompt, run the original capture again to check which packets had a single process candidate.

On **Dashboard**, select a destination on the world map or in the region list. Under **Processes on capture host**, expand a name to open its matching flows in **Investigate → Raw data**, or select a finding title to open its card in **Findings**. The map uses the active protocol and includes traffic in either direction. A shared candidate appeared on a frame cited by the finding. **Linked by process** points to a second finding with independent evidence for the same process instance. Use your browser’s Back button to return to the selection.

### Compare processes across endpoint captures

Upload the two endpoint PCAPNGs in the same Analyze batch with packet parsing enabled. Open **Visualizations → Process connections** and choose the two recordings. The map starts with each capture as a machine node with its processes beneath it, and a link joins the processes that exchanged matching packets. Link width counts distinct socket pairs. Use **Expand** and **Collapse** on a node to drill down, by default through machine → process → IP → port → PID. The drill-down order controls above the map move a level earlier or later, drag its chip, or show and hide it, so you can start from IP addresses instead of processes.

![Visualizations, Process connections: the two capture pickers, the socket-pair and matching-packet counts, the drill-down order chips, and the full map with the docs-server.pcapng and docs-workstation.pcapng machine nodes expanded to their processes and linked where they exchanged matching packets](../images/workbench-v3/18-visualizations-process-connections.png)

*Taken in normal view from the synthetic `docs-workstation.pcapng` and `docs-server.pcapng` pair, because privacy view hides process identities.*

Drag nodes to arrange them and drag the background to pan. A plain scroll wheel scrolls the page; ⌘/Ctrl + scroll or a trackpad pinch zooms the map. **Reset layout** restores the default order, visibility and positions. The order, expansion and layout are saved in this browser for this pair of captures. Select a node or a link to filter the socket-pair list below to the sockets behind it, and select the item again or **Clear** to remove the filter. Select a socket pair to inspect the individual PIDs, and a frame number to open Packet lineage for that file.

![Visualizations, Process connections: the workstation browser process expanded through 192.0.2.10 and TCP 52000 to PID 4388, with that port selected so Map selection filters the socket-pair list to the api-server ↔ browser pair and its TCP connection evidence](../images/workbench-v3/19-visualizations-process-connections-drill-down.png)

*Taken in normal view from the synthetic `docs-workstation.pcapng` and `docs-server.pcapng` pair, because privacy view hides process identities.*

Each process card shows the **Local socket**, the address and port that process owns on its own host. PCAPNG process records carry no address, so the local socket comes from packet direction flags when the capture records them. Otherwise it takes each capture's local address to be the one that appears in more of its saved flows. This applies when the two captures favor different addresses, or when one capture is even and the other favors one. When neither identifies a side it reads "not attributed".

The comparison verifies the original captures against their saved SHA-256 digests. It matches TCP and UDP packets with the same direction, socket tuple, link type, original length and captured bytes, unique in each file and observed within two seconds. NAT, rewritten link headers, different snap lengths, clock skew and incomplete frame samples can leave traffic unmatched. A socket pair groups the same addresses and ports over the capture window. Both PIDs count only when the same matched packet has one exclusive native process observation in each capture. The view supports up to 64 MiB and 100,000 packets per PCAPNG.

**Attach capture-time socket logs** optionally supplements an unknown owner or name in the current view. Select one observation JSON per recorder, shaped as `{"clients":[{"pid":12,"socket":[["curl","12","TCP","192.0.2.1:51000->192.0.2.2:443"]]}]}`. Use bracketed IPv6 sockets. At least one socket, PID and process name must match that capture to attach a log. Log-only labels describe socket observations, while numbered frames retain their original capture evidence.


## Configure and run analysis

**Run setup** summarizes the saved profile, network egress policy, active and skipped stages, OSINT limit, and autosave behavior. Select **Edit settings** to change saved defaults, then **Save changes** before starting a run. **Generate AI threat report** controls only the optional narrative stage for that submission.

### Network egress policy

New runs default to **Offline** so analyzing an untrusted capture never discloses capture-derived IPs, domains, or payload content to external DNS, OSINT, or cloud AI services by accident. Set the saved policy in **Settings** (`cfg_egress_policy`) and select a policy for an individual submission in **Analyze → Upload & configure**. When the job runs, the worker applies the stricter of the submitted policy and the current saved policy. If no policy is saved, the worker looks for `PCAP_HUNTER_EGRESS_POLICY` in its environment. A saved **Offline** policy caps a **Full** submission at **Offline**.

| Policy | Reverse DNS (PTR) | OSINT enrichment | Cloud AI / Subscription CLI | Local LLM (loopback / `host.docker.internal` / RFC1918 / ULA) |
| --- | --- | --- | --- | --- |
| **Offline** *(default)* | Skipped | Skipped | Blocked | Allowed |
| **Intel only** | Allowed (bounded) | Allowed | Blocked | Allowed |
| **Full** | Allowed (bounded) | Allowed | Allowed | Allowed |

- **Upgrade notice:** The workbench shows the upgrade reminder when `cfg_egress_policy` has **not** yet been explicitly saved **and** the saved config contains at least one prior egress-using credential — any OSINT key (`cfg_otx_key`, `cfg_vt_key`, `cfg_abuseipdb_key`, `cfg_greynoise_key`, `cfg_shodan_key`), `cfg_openai_cloud_key` (OpenAI cloud), `cfg_anthropic_key` (Anthropic), or cloud subscription mode (`openai`/`anthropic` set to `subscription`). Saving any `cfg_egress_policy` suppresses the notice. Only `cfg_openai_key` (the legacy field name for the local **LM Studio** key, which remains allowed under **Offline**) is excluded from the trigger; note also that provider keys supplied solely through environment variables rather than saved config do not trigger this saved-config notice.
- **What is skipped and recorded:** Under **Offline**, OSINT enrichment and PTR lookups are skipped; under **Offline** or **Intel only**, cloud LLM report generation (including OpenAI/Anthropic subscription CLIs) is skipped with warning `cloud_llm_blocked_by_egress_policy`. **Run setup**, **Findings**, and **Coverage & gaps** explicitly call out policy-skipped stages rather than showing silent blanks. New workbench and API analyses save an egress receipt with the effective policy, PTR counts, per-provider OSINT request counts, LLM endpoint class/attempt, and `capture_metrics.egress.capture_execution` (`container` or `in-process`).

On-demand WHOIS/RDAP lookups, model loading and subscription checks use the saved policy in **Settings → Threat intelligence**, then `PCAP_HUNTER_EGRESS_POLICY`, then **Offline**. **Intel only** permits WHOIS/RDAP and local model loading. Save **Full** for cloud model loading or subscription checks. Offline analysis can still generate a report through a configured local LLM.

### Parser isolation

By default, each workbench or API capture analysis uses its own disposable Docker container with networking disabled, a read-only root and a read-only snapshot of the capture. TShark runs with `-n`. Zeek receives `ZEEK_DNS_FAKE=1` and parser children run with restricted environments and resource limits. The jobs service performs any policy-permitted enrichment and synthesis after parsing. An unavailable parser container fails the job. Agent captures use their separate offline launcher.

For host development, `PCAP_HUNTER_CAPTURE_EXECUTION=in-process` explicitly enables parsing without container isolation. Only native macOS and Windows Python processes may use this mode with a Docker socket. On Linux, including in containers, a configured or visible Docker socket blocks in-process parsing at startup and before each parser command. Use the default container mode or run without Docker socket access on Linux. The jobs service logs a warning at startup and for each capture job. The saved receipt records `capture_metrics.egress.isolation` as `none`. **Reports → AI threat report** shows it under **Network egress**.

### Packet-depth profiles, job deadlines, and coverage

In **Settings → Analysis pipeline**, **Fast triage** parses the first 50,000 packets, **Balanced** the first 200,000, and **Deep inspection** removes that packet-count limit (`0`). The editable **PyShark packet limit** sets the same parsing depth; it does not promise every other stage will inspect the same subset. Per-flow timestamp/length samples stop at 5,000 while true flow counts and start/end times remain available. More depth costs time and memory.

- **Job deadline and partial results:** Every analysis job runs under a wall-clock budget (`JOB_DEADLINE_SECONDS`, default **1,800 seconds / 30 minutes**). At the deadline, the worker stops the isolated parser, recovers any valid completed checkpoints and skips remaining optional stages. A completed partial job carries `job_deadline`; review the saved coverage before relying on it. A parser that exits early with a usable checkpoint can produce `parser_result_incomplete`.
- **Stage budgets:** HTTP carving caps extraction at 1,000 files, 100 MiB per file, and 1 GiB total, deduplicates by SHA256, and stores carved payloads wrapped with a gzip header (`.carved.gz`) so raw malware bytes are not left directly executable on disk. YARA enforces a 600-second total scan budget. Reverse DNS is bounded to the top 50 public IPs, 2 seconds per lookup, 10 seconds total, with a circuit breaker after 3 consecutive timeouts.
- **Coverage reporting:** In **Run queue**, a failed or cancelled capture shows its reason. For a completed run, **Investigate → MITRE ATT&CK → Coverage & gaps** distinguishes recorded, policy-skipped, timed-out, and missing stages. A partial packet parse or skipped stage limits what a negative result can mean.

## Pipeline stages

The queue displays these ten stages. Packet parsing and Zeek run in parallel after counting; DNS, TLS, beaconing, and carving can run concurrently after their inputs are ready. TLS uses Zeek certificate evidence first. When it needs deep extraction and carving is also enabled, both use a single TShark read. A stage may be skipped or warned about when a policy, deadline, tool, data source, rule set, key, or model prevents it.

| Stage | Main output to inspect |
| --- | --- |
| Packet counting | Capture packet total and baseline for progress/coverage. |
| Packet parsing | Flows, endpoints, protocols, packet timing, and bounded replay samples. |
| Zeek processing | Core logs (`conn.log`, `dns.log`, `http.log`, `ssl.log`) plus optional `files.log`, `notice.log`, `weird.log`, and `x509.log`; surfaces Zeek `notice.log` alerts, `http.log` anomalies (IP-literal `Host`, rare User-Agents, periodic POST URIs, cleartext Basic auth), `files.log` file hashes (exported as IOCs alongside carved hashes), and persisted JA3/JA3S evidence. |
| DNS analysis | Queried domains and signals such as DGA, tunneling, and fast flux. |
| TLS certificates | Certificate metadata and validation alerts when TLS handshakes are present. |
| Beaconing | Ranked periodic-traffic candidates (flow- and connection-level); timing alone is not proof of command and control. |
| HTTP carving | Extracted HTTP bodies (stored wrapped as `.carved.gz`) and their SHA256 hashes when applicable. |
| YARA scanning | Rule matches on carved files when rules and files are available. |
| OSINT enrichment | Provider results for eligible indicators when enabled by egress policy and configured keys. |
| LLM report | Optional narrative based on sanitized analysis evidence (local LLM allowed offline; cloud LLM requires **Full** policy). |

## Review results

### Dashboard, Visualizations, and Findings

**Findings** shows the current risk summary, stage count, policy-skipped stage notes, detector findings with a severity and detector breakdown that filters the list, and links into coverage, enrichment, traffic, and the saved report. **Dashboard** opens with the aggregated world flow map, then capture metrics, risk and detector status, **Traffic at a glance** (protocol share of parsed bytes, destination countries, and the busiest hosts' sent/received split), and the Top 10 IP/domain views. Select a protocol or country to filter the map; select a host or a Top 10 row to open its drill-down in Investigate. Cross-indicator correlations (including IPv6, JA3, fast-flux, TLS, YARA, and DNS signals) and the attack timeline are persisted with every saved analysis so Dashboard, Visualizations, Findings, and PDF reports agree.

**Visualizations** gives each deep-dive chart its own full-width page: **Sankey flow**, **Network graph**, **Process connections**, **Packet sizes**, **Inter-arrival times**, **Traffic heatmap**, and **Attack timeline**. Each page has **Export current chart**, except Process connections, which has its own controls ([Compare processes across endpoint captures](#compare-processes-across-endpoint-captures)). An empty attack timeline is not evidence that nothing happened; use Findings and Investigate for detections. The Dashboard's map, protocol, and country selections do not filter these pages.

Map, protocol, and country selections filter the map; clear the filter to return to the full visual summary. Capture-file size, parsed flow bytes, and replay-sample lengths are different measures and are labeled separately. Dashboard and Visualizations chart and summary downloads are JSON data, not packet exports.

### Evidence, traffic, and threat intelligence

In **Investigate**, choose **Saved analysis** to inspect an older completed run; the default is the latest, and the choice stays as you move between Investigate pages. **Investigate → Evidence** searches the complete *saved* inventory by exact indicator value and type (including IPs, domains, URLs, JA3 fingerprints, and file hashes from carved HTTP payloads and Zeek `files.log`), with 100 records per page, total match counts, and next/previous pages. Select a record to open its drill-down beside the list: location, traffic volume and sent/received bytes, threat-intel verdict, detections that name it, the busiest related saved flows (select a peer to drill into it), and actions for traffic replay, WHOIS/RDAP, packet lineage, and copying the value. Selecting a flow in **Raw data** opens a flow drill-down with each endpoint one click away. **Raw data** provides the saved flow inventory, Zeek log samples (including `notice.log`, `http.log`, and `files.log` when present), and persisted JA3/JA3S records with exact source-IP and protocol filters. Reopened analyses use persisted JA3 evidence. The default isolated job keeps Zeek summaries and samples in SQLite and discards the complete raw logs. The complete saved inventory can still reflect a partial packet parse; a no-match result does not prove absence from the original capture.

**Investigate → Traffic** opens with the all-capture traffic overview (protocol flow counts, top talkers, and traffic over time), then shows parsed protocol bytes beside a bounded replay of retained packet samples. Filter replay by IP, protocol, time range, or private-address exclusion; play, pause, step, and inspect events. The sample and truncation labels explain why replay totals can differ from capture totals. Under **Additional traffic views**, each link opens the matching **Visualizations** page, or the Dashboard's world map or Top 10, and moves keyboard focus there. **Investigate → Threat intel** shows configured provider status separately from observed-only or enriched IOC rows. Select an IP or domain for a WHOIS/RDAP lookup; that interactive lookup itself may use the network.

### ATT&CK hypotheses and notes

**Investigate → MITRE ATT&CK** opens on its **Findings** tab, which lists network-derived technique hypotheses, confidence, and any recorded disposition. Open a row for supporting evidence and limitations; use the **Coverage & gaps** tab to judge missing inputs or policy-skipped stages. The workbench currently **displays** dispositions but has no control to change one. Record your validation, false-positive reasoning, and decision in **Cases → Notes**. Do not treat network evidence alone as proof of endpoint execution. In privacy view, the **Technique evidence JSON** download writes `[NOTE REDACTED]` in place of any analyst note saved with a hypothesis; the technique ID, disposition and confidence stay.

### Packet lineage and detector dispositions

Open **Packet lineage** on a supported detector finding or evidence row to copy filters or download a supporting PCAP ZIP. The ZIP contains `supporting.pcapng` and a manifest with the capture hash, display filter, packet count and any truncation or incomplete search flags. The source capture must still be available and match the saved hash. [Supporting PCAP export](../API.md#supporting-pcap-export)

In Docker, the shared jobs service runs each export in a private, network-disabled container. One worker is reserved for exports. Each key or the workbench can hold two requests, with up to four per database. A full export queue or a 10-second wait for the export worker returns HTTP 503. Retry later.

In the main **Findings** screen, use **Mark benign** on a detector finding and record your reason and scope. The workbench displays the suppression and retains the original finding. The ATT&CK view displays technique dispositions separately. Case notes remain available in **Cases → Notes**.

## Cases and retention

Each Analyze submission creates a case automatically. **Cases** can search cases, create an empty case, open a case's **Analyses**, **Notes**, and **IOCs** tabs, and open a saved analysis in Investigate. Reopen a saved case by selecting it again after a page reload or service restart; the list shows status and severity, but this workbench has no close/reopen-status editor. Notes are saved to the case. The case IOCs tab shows the active analysis's loaded rows; use **Investigate → Evidence** for the complete saved inventory.

### Retention TTLs and `PCAP_HUNTER_PRESERVE_SAVED_DATA`

**Settings → Data & retention** displays retained counts and does not delete data. Cleanup runs in two distinct places:

- **Integrations API hourly GC (`pcap-hunter-api` only):** The hourly retention sweep is scheduled **only** by the Integrations API lifespan. In a **UI-only deployment** (such as `make run-web` or running `pcap-hunter-ui` without `pcap-hunter-api`), there is **no hourly cleanup** of uploaded raw captures, cached PDFs, finished jobs, or expired cases — only the pipeline's per-run directory pruning runs.
- **Pipeline cleanup:** Isolated jobs discard raw Zeek log directories when the job ends. In-process Zeek runs prune local Zeek directories older than 7 days. Carve runs also prune expired carved run directories. In Compose, set the same `PCAP_HUNTER_CARVED_TTL_DAYS` on `pcap-hunter-api` and `pcap-hunter-jobs`.

Set any configurable TTL environment variable below to `0` to keep that category indefinitely (the Zeek per-run directory window is fixed at 7 days):

| Category | Environment variable | Default | Runs in | Notes |
| --- | --- | --- | --- | --- |
| Persisted cases & evidence | `PCAP_HUNTER_CASE_TTL_DAYS` | `0` (forever) | API hourly GC | `PCAP_HUNTER_PRESERVE_SAVED_DATA=1` (set in Compose) guards **only** saved-case expiry in API GC. Persisted case evidence (analysis metadata, Zeek display samples, JA3/JA3S evidence, correlations, timelines, IOCs) stays in SQLite. |
| Uploaded raw captures | `PCAP_HUNTER_CAPTURE_TTL_DAYS` | `7` days | API hourly GC | Falls back to `PCAP_HUNTER_API_PCAP_TTL_DAYS`; active jobs are never deleted. Not cleaned in a UI-only deployment. |
| Carved files & run dirs | `PCAP_HUNTER_CARVED_TTL_DAYS` | `30` days | API hourly GC + next carve run | Falls back to `PCAP_HUNTER_API_ARTIFACT_TTL_DAYS`; unaffected by `PCAP_HUNTER_PRESERVE_SAVED_DATA=1`. |
| Raw host Zeek log dirs | *(fixed 7-day window)* | `7` days | Next in-process Zeek run | Isolated jobs discard full logs at the end of each run. Saved evidence stays in SQLite. |
| Cached PDFs & finished jobs | `PCAP_HUNTER_API_ARTIFACT_TTL_DAYS` / `PCAP_HUNTER_API_JOB_TTL_DAYS` | `30` days | API hourly GC | Cached PDFs regenerate on demand. Not cleaned in a UI-only deployment. |

In Docker Compose, `PCAP_HUNTER_PRESERVE_SAVED_DATA=1` protects **saved cases in SQLite** even if `PCAP_HUNTER_CASE_TTL_DAYS` is set. Raw uploads and carved payloads still follow their own retention windows. For deliberate deletion, a full-scope operator can use `DELETE /api/v1/cases/{case_id}` on the authenticated Integrations API. A running job blocks deletion with HTTP `409`; otherwise the endpoint deletes the case's database rows first and returns HTTP `204` to confirm **database deletion**. Artifact cleanup afterwards is **best effort**: it attempts to remove uploaded captures in `data/api_uploads/` by default, or under `PCAP_HUNTER_API_UPLOADS_DIR` if set (`<case_id>.pcap` and `<case_id>_<n>.pcap|pcapng`), cached PDFs (`data/reports/<case_id>.pdf` and `.pdf.findings`), and matching per-run `data/zeek/<case_id>_<hex8>/` and `data/carved/<case_id>_<hex8>/` directories. A `204` does not guarantee every file left disk (for example, if permissions prevent removal), and captures submitted by existing container path (`POST /api/ui/paths`) are outside this cleanup. See the [case deletion contract](../API.md#case-management) before using it. Agent credentials cannot delete cases.

## Reports and exports

**Reports → Full report** (the first Reports page) shows the same report as the PDF as a page in the workbench, with **Download PDF** beside it. **Open in new tab** opens it on its own page, which you can also print, and **Re-render** rebuilds it from the latest saved data. Like the PDF, it uses the analysis selected in the workbench: the latest by default, or the one you chose in **Investigate → Saved analysis** or opened from **Cases**. The page runs no scripts, makes no network requests, and is hidden in privacy view because it shows capture IPs and case details.

![Reports, Full report: the report for the synthetic two-capture batch shown as a page in the workbench, with Re-render, Open in new tab and Download PDF above it](../images/workbench-v3/23-reports-full-report.png)

*Taken in normal view from the synthetic `docs-workstation.pcapng` and `docs-server.pcapng` pair, because privacy view hides the Full report.*

**Reports → AI threat report** displays the saved narrative, if generated, with evidence coverage and egress labels. When the model returns a validated cited report, use the citations to check it against the saved evidence. External links in rendered reports are defanged and embedded images are replaced with `[image omitted]` so report content cannot trigger outbound browser requests. **Refresh** reloads saved state; it does not start a new LLM job. Without a narrative, deterministic evidence and exports remain available. Privacy view hides the narrative and the claim statements, because written prose can describe locations or people in ways the label replacement cannot catch; the claim outcome, evidence coverage and egress details stay.

- **Download PDF:** Generates or serves a cached PDF of the **analysis selected in the workbench**, the same one the Full report shows. The Integrations API's `GET /api/v1/cases/{case_id}/report.pdf` uses the case's latest analysis unless the request passes `analysis_id`. The PDF needs the rendering libraries supplied by Docker and includes the persisted correlations, attack timeline, and dashboard charts. The PDF generator embeds charts as inline SVG. If SVG conversion fails, the **Visual Overview** shows how many charts were omitted. The rest of the report can still render.
- **Reports → Exports:** Offers download cards for the PDF report with dashboard, the saved narrative as Markdown, complete saved evidence plus flows as JSON, and the active evidence inventory (including carved and Zeek `files.log` file hashes) as CSV. Browser evidence export stops above 20 MiB and asks you to narrow the query or use paginated API retrieval. In privacy view the Markdown and PDF downloads are unavailable, and **Export dashboard** on the Dashboard writes `[NARRATIVE REDACTED]` in place of the narrative, the AI summary and each claim statement. Downloads in privacy view also write `[NOTE REDACTED]` for an ATT&CK analyst note and `[RULE METADATA REDACTED]` for a YARA match's rule metadata, custom keys included; the rule name, tags and match counts stay. A saved ATT&CK disposition that is not one of the three the workbench offers is written as `[DISPOSITION REDACTED]`. A large evidence record saved in parts gets the same treatment as a whole one, and the locator of a part never names a rule author's metadata key.
- **MITRE & API exports:** **Investigate → MITRE ATT&CK → Exports** offers an ATT&CK Navigator layer and technique-evidence JSON. The separate [Integrations API](../API.md#ioc-feed) provides IOC feeds in JSON, CSV, and STIX (including file hashes).

## Configure optional services

### LLMs and reports

In **Settings → LLM & reports**, choose **LM Studio**, **OpenAI**, or **Anthropic**. For LM Studio, start its local server and use the OpenAI-compatible base URL; Docker defaults to `http://host.docker.internal:1234/v1` for a server on the host (allowed even under the **Offline** egress policy). For cloud providers, select **API key**, enter the provider key and model, or use **Load model list**, and set the run or default egress policy to **Full** when you want cloud synthesis. Choose report language and context window, then **Save changes**. Secrets are write-only in the browser, encrypted with the key in `pcap-hunter-config-keys`, and cleared automatically if you change a provider's base URL to a different host without re-entering a key.

Anthropic **Subscription** uses your signed-in `claude` CLI and requires the **Full** egress policy. Codex subscription reports are unavailable until a tool-free profile is verified. On codex-cli 0.174.0, `unified_exec` stays enabled after all features are disabled. Install and sign in on the host, choose the provider/authentication mode, optionally enter a model, and select **Check subscription**. With Docker, start `make subscription-bridge` on the host first; host development invokes the CLI locally. The bridge uses a protected token and passes sanitized report input to a tool-disabled CLI run. See the [subscription setup and Linux/moved-data options](../../README.md#llm-subscription-mode). The plan's usage limits and provider terms still apply.

### OSINT and YARA

In **Settings → Threat intelligence**, enter keys for any of VirusTotal, AbuseIPDB, GreyNoise, OTX, or Shodan, and choose how many top public IPs to enrich (default 50; `0` means all). Cache can reuse recent results. Save settings and choose **Intel only** or **Full** egress before a new run; enrichment contacts external services, and missing provider coverage is distinct from a clean provider result. **Settings → Tools & YARA** shows Zeek/TShark detection (the v3 settings API rejects manual `cfg_zeek_bin`/`cfg_tshark_bin` overrides with HTTP 422) and sets a directory scanned recursively for `.yar`/`.yara` rules. A rule match needs a carved file and applicable rules.

## API keys and agent access

**Settings → API access** is informational; the React workbench does not create or reveal integration keys. The separate port-8000 service uses bootstrap `PCAP_HUNTER_API_KEY`/`PCAP_HUNTER_FEED_KEY` values or database-backed `phk_` keys managed through its authenticated admin API. The older Streamlit interface has an **API Keys** tab; that tab is not in v3. See [authentication and key management](../API.md#api-key-management). The port-8501 `/api/ui/*` routes are for the local browser, not an integration contract.

**Settings → Agent access** creates a separate, expiring `pha_` credential for selected cases and permissions. Copy it when it is shown once; revoke it there when finished. Agent capture submissions run in isolated offline workers without OSINT or LLM calls. The case-scoped REST API is on port 8000; MCP access is a **local stdio adapter** in the API container, not a remote MCP endpoint. Follow [agent setup, limits, and examples](../AGENT_USAGE.md).

## Troubleshooting

| Symptom | Check and action |
| --- | --- |
| OSINT, rDNS, or cloud AI was skipped after upgrading | New runs default to the **Offline** egress policy. Choose **Intel only** (rDNS + OSINT) or **Full** (adds cloud AI) in **Settings** or per run in **Analyze → Upload & configure**. |
| Prompted for launch token or `/api/ui/*` returns `401` | `PCAP_HUNTER_UI_AUTH=token` or `PCAP_HUNTER_UI_TOKEN` is enabled. Open the reusable `/?token=...` URL printed in the `pcap-hunter-ui` startup logs (or your configured secret) to set the session cookie; if you just edited `docker-compose.yml`, recreate the container with `docker compose up -d pcap-hunter-ui`. |
| Tool check needed; packet or Zeek stage missing | Open **Settings → Tools & YARA**. Use `make doctor` for a host installation, or the supported Docker image with bundled tools. Review **Coverage & gaps** before interpreting findings. |
| Upload rejected | Confirm `.pcap`/`.pcapng`, a nonempty valid capture, server limits (default 2 GiB/file, 5 GiB/batch, 50 files), and free space in the configured upload directory (`./data/api_uploads` by default, or `PCAP_HUNTER_API_UPLOADS_DIR` if set). On Linux, ensure the bind path is writable by `uid 1000` (`sudo chown -R 1000:1000 <bind-path>` or equivalent). For a path submission, use an allowed path visible **inside** the container. |
| Run finishes with `job_deadline` warning | The capture exceeded `JOB_DEADLINE_SECONDS` (default 1,800 s). Partial results are saved; use a smaller packet limit (**Fast triage** / **Balanced**) or raise `JOB_DEADLINE_SECONDS`. |
| Run fails or disk fills | Read the per-file reason in **Analyze → Run queue** and check free space on `./data` (or `PCAP_HUNTER_DATA_BIND`), Docker storage, and `pcap-hunter-upload-tmp` (tool scratch). Export needed case data before any manual cleanup. |
| Saved API keys unreadable after restore | Check that `pcap-hunter-home` and `pcap-hunter-config-keys` came from the same backup. Follow the shutdown and restore steps above. |
| LLM unavailable | Turn off the optional AI report for a deterministic run. For LM Studio, start its server and verify the Docker host URL; for a cloud key check endpoint/model/key and set egress policy to **Full**; for subscription mode start the host bridge, set **Full** egress, and use **Check subscription**. |
| PDF unavailable or charts omitted | Use the Docker runtime with its PDF libraries, or check the host's WeasyPrint/Pango installation. The visual overview reports any SVG rendering failures. A case needs a completed saved analysis. |
