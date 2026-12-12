# PCAP Hunter

[![CI](https://github.com/ninedter/pcap-hunter/actions/workflows/ci.yml/badge.svg)](https://github.com/ninedter/pcap-hunter/actions/workflows/ci.yml)
[![Version: v3.2.0](https://img.shields.io/badge/version-v3.2.0-2563eb.svg)](CHANGELOG.md#320---2026-12-11)
[![Python 3.13](https://img.shields.io/badge/python-3.13-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **[繁體中文版 README (Traditional Chinese)](docs/zh-TW/README.md)**

**PCAP Hunter** is a threat-hunting workbench for packet captures. You upload a
`.pcap` or `.pcapng` file. It runs **Zeek** and **TShark**, applies a set of
network detectors, and keeps the results as a case that you can search, link
and export. Optional OSINT lookups and an optional **LLM** report build on the
same saved evidence. Packet analysis, findings and exports all work offline,
without an LLM or an OSINT key.

It is built for SOC analysts, threat hunters and incident responders who need
to move from a capture to verified findings and a handoff: a report, IOC feed,
STIX bundle or ATT&CK layer. It runs on your own machine. The supported
deployment binds the workbench and API to loopback for a single trusted operator.

This README follows the current source. Changes that are not in a tagged release
yet are listed under [Unreleased](CHANGELOG.md#unreleased) in the changelog;
release images built from earlier tags do not include them.

![PCAP Hunter Dashboard in privacy view](docs/images/workbench-v3/03-dashboard.png)

> Screenshots in this repository are taken in the workbench's privacy view. It
> replaces addresses, hostnames, case details, capture filenames, secrets, email
> addresses, local paths and precise locations with labels such as `[IP 01]`,
> `[HOST 01]` and `[CAPTURE 01]` before the screenshot is taken. The exception is
> images 18–23, which are taken in normal view from a synthetic capture pair,
> because privacy view hides process identities.

📖 **[Workbench manual (English)](docs/en/workbench-manual.md)** | **[工作台使用手冊 (繁體中文)](docs/zh-TW/workbench-manual.md)** | **[Prebuilt image guide](docs/install-prebuilt-image.md)** | **[Changelog](CHANGELOG.md)**

---

## Contents

- [Quick start](#quick-start)
- [Visual tour](#visual-tour)
- [What the analysis does](#what-the-analysis-does)
- [Security model](#security-model)
- [Upgrade notes](#upgrade-notes)
- [Installation](#installation)
- [Operating the services](#operating-the-services)
- [Configuration](#configuration)
- [Integrations API](#integrations-api)
- [Agent access](#agent-access)
- [Architecture](#architecture)
- [Development](#development)
- [Documentation](#documentation)
- [License](#license)

---

## Quick start

Docker is the supported way to run the workbench. The image contains the tested
Zeek, TShark, Python and PDF dependencies, so the host needs only Docker.

```bash
git clone https://github.com/ninedter/pcap-hunter.git
cd pcap-hunter
make docker-up        # build the image, then start the workbench and its jobs service
```

On Linux, run `mkdir -p ./data && sudo chown -R 1000:1000 ./data` before
`make docker-up`: the containers run as uid 1000 and need a writable `./data`
(see [Option A — Docker](#option-a--docker-recommended)).

Open <http://localhost:8501>. The first build compiles Zeek and TShark from
source and can take tens of minutes. To skip that, pull a signed multi-arch
release image instead: see **[Install the prebuilt image](docs/install-prebuilt-image.md)**.

`make docker-up` starts `pcap-hunter-ui` and the `pcap-hunter-jobs` service it
depends on. To also run the Integrations API (port 8000) and the agent launcher,
start the whole Compose project. Compose needs `DOCKER_GID`, the Docker socket's
group as containers see it. `make docker-up` looks it up for you. When you run
Compose yourself, export it first:

```bash
export DOCKER_GID="$(docker run --rm --pull never --network none \
  -v /var/run/docker.sock:/var/run/docker.sock:ro pcap-hunter:latest \
  python -c 'import os, sys; print(os.stat(sys.argv[1]).st_gid)' /var/run/docker.sock)"
docker compose up -d   # workbench, jobs service, Integrations API and agent launcher
make docker-down       # stop everything
```

On Docker Desktop the value is `0`. On Linux with Docker Engine you can also use
`stat -c '%g' /var/run/docker.sock`.

### First run with the bundled capture

The repository includes a small synthetic capture,
[`tests/fixtures/e2e_small.pcap`](tests/fixtures/e2e_small.pcap). It holds DNS,
one HTTP download, short TCP sessions and periodic UDP traffic, and no TLS
handshake. It is a file in your checkout, not a path inside the image.

1. Open **Analyze → Upload & configure** and choose the file.
2. Keep the default **Offline** network policy and turn off **Generate AI threat report**.
3. Select **Analyze capture**. **Analyze → Run queue** shows each stage. Reloading the page does not stop the job.
4. When it finishes, select **Review findings**, then look at **Dashboard**, **Visualizations**, **Investigate → Evidence** and **Cases**.

Empty TLS and enrichment sections are expected for this file. They are not a
clean verdict for other captures.

### Shared hosts and jump boxes

The workbench has no login by default and is bound to `127.0.0.1:8501`. On a
shared host, enable the optional launch token on `pcap-hunter-ui`: uncomment
`PCAP_HUNTER_UI_AUTH: token` in `docker-compose.yml` (or set
`PCAP_HUNTER_UI_TOKEN` to a secret you choose). Then **recreate** the container:
run `make docker-up` again, or `docker compose up -d pcap-hunter-ui` with
`DOCKER_GID` exported. `docker compose restart` keeps the old environment.

The startup log prints a `http://localhost:8501/?token=...` launch URL (with
`PCAP_HUNTER_UI_TOKEN`, open `/?token=<your secret>`). Open it through a local
port forward. The token is exchanged for an `HttpOnly`, `SameSite=Strict`
cookie and removed from the address bar; `/api/ui/*` then requires the cookie.
Exchanging the token does **not** consume it, so the launch URL stays reusable
while its secret is valid. Keep it private. With `PCAP_HUNTER_UI_AUTH=token` the
token changes whenever `pcap-hunter-ui` restarts or is recreated. With
`PCAP_HUNTER_UI_TOKEN` it stays fixed until you change the variable and
recreate the container. The session cookie secret changes on every UI restart
in both modes.

The session cookie is shared across ports on the same hostname. Reserve the
workbench hostname for trusted services, or give the workbench its own hostname.

---

## Visual tour

The left menu follows the order of an investigation. A section with several
views opens as a list of sub-pages. The current section stays open, and the
arrow beside another section opens its list without leaving the page. Selecting
a section's name returns to the sub-page you last used there. Every sub-page
has its own address, such as `/investigate/traffic`, so a refresh, **Back** or a
copied link returns to the same view. Older links such as
`/dashboard#sankey-flow` and `/analyze?view=runs` redirect to the matching page.
On screens 820 px wide or narrower, the menu becomes a row of icons and each
section shows its sub-pages as a scrolling row of links at the top of the page.

| Section | Sub-pages |
| --- | --- |
| **Analyze** | Upload & configure · Run queue |
| **Dashboard** | single page |
| **Visualizations** | Sankey flow · Network graph · Process connections · Packet sizes · Inter-arrival times · Traffic heatmap · Attack timeline |
| **Findings** | single page |
| **Investigate** | Evidence · Traffic · MITRE ATT&CK · Threat intel · Raw data |
| **Reports** | Full report · AI threat report · Exports |
| **Cases** | single page |
| **Settings** | LLM & reports · Threat intelligence · Analysis pipeline · Tools & YARA · Map & location · API access · Agent access · Data & retention · Runtime logs |

### Analyze

**Upload & configure** accepts one capture or a batch. Drag `.pcap` or
`.pcapng` files onto the page, or add a path that the server can read inside its
allowed capture directories. Several files become one batch case with
cross-file correlation. **Run setup** summarizes the saved profile, the network
egress policy, the active and skipped stages and the OSINT limit.
**Generate AI threat report** controls only the optional report stage for that
submission.

**Run queue** lists active, completed, failed and cancelled jobs with their
stage and progress. Jobs are stored in SQLite and run in the background, so
closing the browser does not stop them.

- Uploads stream straight to disk and are checked for PCAP/PCAPNG magic bytes.
  The defaults are 2 GiB per file (`PCAP_HUNTER_API_MAX_PCAP_BYTES`), 50 files
  and 5 GiB per batch. The browser reads the limits from the server.
- If validation or queueing fails, files created for that batch and the
  provisional case are removed.

![Analyze, Upload & configure: one masked capture ready to upload, with Run setup on the Offline policy, the Balanced profile and no AI report](docs/images/workbench-v3/01-analyze-upload.png)

![Analyze, Run queue: a completed one-capture run at 100%, with completed stages checked and skipped stages shown as skipped with their reason](docs/images/workbench-v3/02-analyze-run-queue.png)

### Dashboard

The Dashboard opens with the world flow map. Destinations are grouped by
continent, country and city, and an expandable region list keeps every
underlying endpoint. Below the map are the capture metrics (packets, parsed
bytes, flows, unique IP endpoints and time span), risk and detector status,
**Traffic at a glance** (protocol share of parsed bytes, destination countries
and the busiest hosts' sent/received split) and the Top 10 tables.

Selecting a protocol or country filters the map. Selecting a host or a Top 10
row opens it in Investigate. Selecting a map destination shows the
capture-host processes seen on its flows, when the capture recorded them.
Capture size, parsed flow bytes and replay sample sizes are different measures
and are labeled separately.

![Dashboard: capture summary and filters above the world map, which groups nine public destinations by continent, with the selected destination and the destinations-by-region tree on the right](docs/images/workbench-v3/03-dashboard.png)

### Visualizations

Each chart that used to sit at the bottom of the Dashboard now has its own page
at full content width. Every page except Process connections has an
**Export current chart** action (JSON data, not a packet export); Process
connections has its own controls. Dashboard map, protocol and country
selections do not filter these pages.

- **Sankey flow** traces traffic from client to service to server.
- **Network graph** plots each host as a node sized by its connection count, with local hosts in red.
- **Process connections** compares two endpoint PCAPNG captures from the same
  batch, chosen as **First capture** and **Second capture**. It links the
  processes on each machine that exchanged the same packets and counts the
  matching socket pairs and packets. Nodes can be dragged and expanded through
  machine, process, IP, port and PID. **Drill-down order** moves any level
  below Machine or hides it, and the map shows at most 600 nodes at a time.
  **Expand all**, **Collapse all**, **Fit view** and **Reset layout** sit above
  the map. Selecting a node or a link filters the socket-pair list under the map
  to the pairs behind it, and the selected pair shows a matching frame and the
  PID recorded on each machine. Layouts last for the browser tab session, with a
  separate layout for each capture order. Each capture is limited to 64 MiB and
  100,000 packets. Privacy view hides this page's process identities.
- **Packet sizes** and **Inter-arrival times** are distributions of bytes per packet and seconds between packets.
- **Traffic heatmap** shows sampled packet activity. Times are measured over the window the sampled packets cover: each row is labelled with its time span, and hovering over a cell shows that cell's span. A note under the chart states when the sampled window is shorter than the capture. An older analysis without a saved span has it rebuilt from its saved samples when they allow, and shows neutral bucket labels only when they do not.
- **Attack timeline** plots analytical observations by severity on a time axis sized to the capture, in seconds, minutes, hours or days. An empty timeline is not evidence that nothing happened.

![Visualizations, Sankey flow: masked client nodes flowing through DNS and TCP services to masked destinations](docs/images/workbench-v3/04-visualizations-sankey-flow.png)

![Visualizations, Network graph: twelve masked hosts plotted as nodes sized by their connection count, with local hosts in red](docs/images/workbench-v3/05-visualizations-network-graph.png)

![Visualizations, Process connections: First capture docs-server.pcapng and Second capture docs-workstation.pcapng with 5 socket pairs and 65 unique matching packets, the Drill-down order chips, Expand all, Collapse all, Fit view and Reset layout, and both machines expanded to their processes and joined by five process links](docs/images/workbench-v3/18-visualizations-process-connections.png)

*Taken in normal view from the synthetic `docs-workstation.pcapng` and `docs-server.pcapng` pair, because privacy view hides process identities. Both machines open at the process level by default.*

![Visualizations, Process connections: the workstation's browser process expanded through 192.0.2.10 and TCP 52000 to PID 4388, with that port selected so the Map selection line shows 1 socket pair, the list shows api-server to browser, and its TCP connection evidence names api-server PID 812 and browser PID 4388](docs/images/workbench-v3/19-visualizations-process-connections-drill-down.png)

*Taken in normal view from the synthetic `docs-workstation.pcapng` and `docs-server.pcapng` pair, because privacy view hides process identities. The map is panned to the workstation side, so the server's processes are off the left edge.*

![Visualizations, Traffic heatmap: a grid of sampled packet activity with each row labelled by its time span within the window the sampled packets cover](docs/images/workbench-v3/06-visualizations-traffic-heatmap.png)

![Visualizations, Attack timeline: one medium-severity observation matching its finding, plotted on a time axis sized to the capture](docs/images/workbench-v3/07-visualizations-attack-timeline.png)

### Findings

Findings explains the current verdict and keeps pipeline coverage and
policy-skipped stages visible. The verdict counts active detector findings once.
Marking a finding benign lowers it, and the original finding is kept with the
reason and scope you record. A capture whose only risk evidence is an OSINT
provider verdict shows LOW and points to **Investigate → Threat intel**.

A severity and detector breakdown filters the finding cards. **By process**
filters them to one capture-host process instance, and **Related by process**
links two findings from different detector families that share a process.
Each finding can open **Packet lineage**: copy-ready display filters and a
supporting PCAP download (see [Security model](#isolated-parsers-and-exports)).

![Findings: a medium-risk verdict, stages skipped by network policy, severity and detector breakdowns, and a DNS tunneling finding card](docs/images/workbench-v3/08-findings.png)

![Findings, By process: four workstation process instances with their start times and finding counts, sync-agent PID 4120 selected so its two findings show, and the beacon finding's Related by process link expanded to the outbound traffic asymmetry finding on the same process](docs/images/workbench-v3/20-findings-by-process.png)

*Taken in normal view from the synthetic `docs-workstation.pcapng` and `docs-server.pcapng` pair, because privacy view hides process identities.*

### Investigate

**Saved analysis** selects which completed run to inspect; the default is the latest.

- **Evidence** searches the complete saved inventory by exact value and type:
  IPs, domains, URLs, JA3 fingerprints and file hashes. It shows 100 records per
  page with total counts. Selecting a record opens a drill-down with location,
  volume, threat-intel verdict, the detections that name it, related flows and
  actions for replay, WHOIS/RDAP, packet lineage and copying.
- **Traffic** starts with the all-capture overview (protocol flow counts, top
  talkers and traffic over time). A replay of retained packet samples can be
  filtered by IP, protocol and time range and stepped through. Internal,
  external and special-address lanes show direction without claiming location.
  Its **Additional traffic views** links open the matching Visualizations page.
- **MITRE ATT&CK** presents network observations as technique hypotheses, not
  proof of execution on an endpoint, with confidence, disposition,
  **Coverage & gaps** and Navigator exports.
- **Threat intel** keeps VirusTotal, AbuseIPDB, GreyNoise, OTX and Shodan coverage
  distinct from a provider that returned no data, with verdict, ASN,
  organization, score and WHOIS/RDAP access.
- **Raw data** holds the saved flow inventory, Zeek log samples, JA3/JA3S
  records and carved-file and YARA metadata. Selecting a flow opens a drill-down,
  including **Processes on capture host → View frames** when the capture recorded them.

![Investigate, Evidence: the IP inventory with masked addresses beside the details panel, which privacy view hides](docs/images/workbench-v3/09-investigate-evidence.png)

*In privacy view, the details panel for a selected record shows only a notice. Outside privacy view it holds the drill-down described above.*

![Investigate, Traffic: the communication replay paused at the start, with its controls, the selected DNS exchange and the internal, external and special-address lanes](docs/images/workbench-v3/10-investigate-traffic.png)

*The communication replay further down the Traffic page, paused at the start. With reduced motion turned on, playback stays paused.*

![Investigate, MITRE ATT&CK: two technique hypotheses, DNS command and control and exfiltration, at 70% confidence and not yet reviewed](docs/images/workbench-v3/11-investigate-mitre-attack.png)

![Investigate, Threat intel: all five providers not configured, and masked IPs listed as observed only](docs/images/workbench-v3/12-investigate-threat-intel.png)

*Offline, with no OSINT keys stored: every provider reads Not configured and each address is Observed only, with no enrichment data.*

![Investigate, Raw data: the saved flow inventory with masked endpoints beside the details panel, which privacy view hides](docs/images/workbench-v3/13-investigate-raw-data.png)

*In privacy view, the details panel for a selected flow shows only a notice.*

![Investigate, Raw data: flows scoped to browser PID 4388, the selected flow's supporting frames grouped as Only selected process and Shared candidates, and the flow drill-down listing two browser instances under Processes on capture host](docs/images/workbench-v3/21-investigate-raw-data-processes.png)

*Taken in normal view from the synthetic `docs-workstation.pcapng` and `docs-server.pcapng` pair, because privacy view hides process identities. Supporting frames appear when Raw data is opened for one process. This image was opened from **Findings → By process** for browser PID 4388, then **View destinations on map**, then **Open 4 matching flows** on endpoint `192.0.2.20`.*

![Packet lineage for frame 2, a shared frame: two recorded browser candidates, PID 4388 selected and PID 4391, above the tshark display filter, Copy tshark and Download supporting PCAP](docs/images/workbench-v3/22-investigate-packet-lineage-processes.png)

*Taken in normal view from the synthetic `docs-workstation.pcapng` and `docs-server.pcapng` pair, because privacy view hides process identities. Selecting a supporting frame number opens this dialog.*

### Reports

- **Full report** shows the PDF's content as a page in the workbench, with
  **Download PDF** beside it. **Open in new tab** gives a printable page and
  **Re-render** rebuilds it from saved data. The page runs no scripts and makes
  no network requests. Privacy view hides it, because it shows capture
  addresses and case details.
- **AI threat report** shows the saved narrative with its evidence coverage,
  citations and egress receipt. **Refresh** reloads saved state; it does not
  start a new LLM job.
- **Exports** downloads the PDF report, the narrative as Markdown, saved
  evidence and flows as JSON, and the evidence inventory as CSV.

The Full report and **Download PDF** use the analysis selected in the
workbench: the latest by default, or the one you chose in
**Investigate → Saved analysis** or opened from **Cases**. The Integrations
API's `GET /api/v1/cases/{case_id}/report.pdf` uses the case's latest analysis
unless the request names one with `analysis_id`.

![Reports, Full report: the report for the synthetic workstation capture shown as a page in the workbench, with Re-render, Open in new tab and Download PDF above its title block and the start of its table of contents](docs/images/workbench-v3/23-reports-full-report.png)

*Taken in normal view from the synthetic `docs-workstation.pcapng` and `docs-server.pcapng` pair, because privacy view hides the Full report.*

<!-- ![Reports, AI threat report](docs/images/workbench-v3/14-reports-ai-report.png) -->
<!-- SCREENSHOT: capture 14-reports-ai-report.png following the "Regenerating doc screenshots" procedure below (requires a run with an AI threat report) -->

![Reports, Exports: download cards for the PDF report, the Markdown report, the JSON evidence and the CSV IOC inventory; in privacy view both report cards note their content is hidden and disable download, while JSON and CSV remain active](docs/images/workbench-v3/15-reports-exports.png)

*In privacy view, the PDF card notes that the PDF is hidden and the Markdown card notes that the narrative is hidden with download disabled; the JSON evidence and CSV IOC downloads remain available.*

### Cases

Every Analyze submission creates a case. Cases keep captures, analyses, IOCs,
severity, status, tags and notes together across sessions. Open a case to see
its **Analyses**, **Notes** and **IOCs** tabs, or open a saved analysis in
Investigate.

![Cases: an open case on its Analyses tab, with a redacted title, its status and severity, and one saved analysis](docs/images/workbench-v3/16-cases.png)

*An open case on its Analyses tab. Opening a case replaces the case list with this view.*

### Settings

Settings sits at the foot of the menu, next to the system-health summary. Each
sub-page edits part of one saved configuration, and a single save bar keeps
unsaved changes while you move between sub-pages. Stored secrets are write-only
in the browser and encrypted at rest.

- **LLM & reports**: provider, authentication, model, report language and context budget.
- **Threat intelligence**: OSINT keys, the number of public IPs to enrich, caching and a live provider check.
- **Analysis pipeline**: packet-depth preset and the stages to run.
- **Tools & YARA**: detected Zeek and TShark, and the YARA rules directory.
- **Map & location**: the home location used by the map.
- **API access**: Integrations API status (read-only; keys are managed through the API).
- **Agent access**: create and revoke case-scoped agent credentials.
- **Data & retention**: retained counts and retention status. The browser never deletes data.
- **Runtime logs**: the 50 most recent job-queue entries, read-only.

![Settings, LLM & reports: LM Studio selected with a masked base URL, an empty API key field and the save bar, with the nine Settings sub-pages in the menu](docs/images/workbench-v3/17-settings-llm.png)

---

## What the analysis does

### Pipeline

| # | Stage | Main output |
| --- | --- | --- |
| 1 | Packet counting | Packet total via Capinfos, with TShark as a fallback |
| 2 | Packet parsing | Flows, endpoints, protocols and timing from TShark fields (200,000 packets by default) |
| 3 | Zeek | `conn`, `dns`, `http`, `ssl` logs, plus `files`, `notice`, `weird` and `x509` when present |
| 4 | DNS analysis | DGA, tunneling, fast flux, NXDOMAIN and query velocity |
| 5 | TLS certificates | Chain validation and self-signed, expired and future-dated certificates |
| 6 | Beaconing | Flow- and connection-level periodicity ranking |
| 7 | HTTP carving | Extracted bodies with SHA-256 hashes |
| 8 | YARA | Rule matches on carved files |
| 9 | OSINT | Provider reputation for eligible indicators, when policy and keys allow |
| 10 | LLM report | Optional narrative from sanitized evidence |

Packet parsing and Zeek run in parallel. DNS, TLS, beaconing and carving can
then run concurrently. TLS uses Zeek certificate evidence first. When it needs
deep extraction and carving also runs, both share one TShark read. Every
external tool call has a timeout, and each job has a 30-minute deadline
(`JOB_DEADLINE_SECONDS`) after which valid partial results are kept and labeled.

**Analysis pipeline** profiles set the parsing depth: **Fast triage** (50,000
packets), **Balanced** (200,000) and **Deep inspection** (no packet limit).

### Detectors and scoring

- **Correlation and risk scoring** combine signals with `1 − Π(1 − wᵢsᵢ)`, so
  weak signals compound with diminishing returns. Confirmed Tier 1 OSINT
  detections set a score floor. Correlations and the attack timeline are saved
  with every analysis.
- **IOC severity** takes the highest corroborating finding. Private, loopback
  and other non-global addresses are never raised above medium by corroborating
  findings, so a victim host does not appear as a high-severity indicator.
- **DNS**: entropy- and pronounceability-based DGA scoring, tunneling, fast flux
  over newly introduced addresses, and query velocity. Zeek `dns.log` rows with
  no timestamp are kept for every measure except the time-based ones (fast-flux
  rate, velocity and first/last seen).
- **TLS**: certificate validation and JA3/JA3S fingerprints matched against a
  built-in catalog of 23 known malware and tool fingerprints (for example
  Cobalt Strike, Trickbot, Emotet and QakBot).
- **Beaconing**: interval regularity, jitter and volume consistency, with
  penalties for infrastructure resolvers, inherently periodic protocols and
  common service ports. Timing alone is not proof of command and control.
- **Flows**: directional exfiltration candidates (10:1 byte ratio and at least
  1 MB) and C2-suspect ports; ATT&CK mapping requires sustained use of such a port.
- **Zeek**: `notice.log` alerts, `http.log` anomalies (IP-literal `Host`, rare
  User-Agents, periodic POST URIs, cleartext Basic auth) and `files.log`
  MD5/SHA-1/SHA-256 hashes exported as IOCs with carved hashes.
- **Detector registry**: findings are versioned with their detector and profile
  hash. A per-detector budget keeps a flood of one finding type from pushing out
  others.

### Capture-host processes

Captures taken with Wireshark 5's `dumpcap` record which local process sent or
received each packet. On the endpoint, list interfaces with `dumpcap -D`, then
record with `dumpcap -i <n> --process-info=basic -w endpoint.pcapng`. PCAP
Hunter also reads legacy macOS Darwin process annotations. It stores the process
name, PID and available start time, and leaves out command lines, paths and user
names. Ordinary PCAPs and captures taken on another host generally lack this
evidence.

Reading native process records needs TShark 5.0 or later on the analysis host.
The Docker image ships TShark 5.0.0; a host install with an older TShark shows
no native process records.

Each retained frame lists the process candidates recorded on it:

- **Only selected process** (sole): the capture names the selected process as the only candidate.
- **Shared candidates**: the capture names other processes on the same frame too.
- **Exclusivity unknown** (uncertain): the saved evidence cannot show whether another process was present.

Frames without a retained annotation show no candidates. Processes appear in
map destination details, Raw data flows, **Findings → By process** and
**Visualizations → Process connections**, which compares captures of up to
64 MiB and 100,000 packets each. Shared supporting-packet downloads strip PCAPNG
process metadata. The tour shows them under [Visualizations](#visualizations),
[Findings](#findings) and [Investigate](#investigate). The manual covers
[capture-host process names](docs/en/workbench-manual.md#capture-host-process-names)
and [comparing endpoint captures](docs/en/workbench-manual.md#compare-processes-across-endpoint-captures).

### OSINT enrichment

VirusTotal, AbuseIPDB, GreyNoise, OTX and Shodan are queried in parallel with
bounded retries, `Retry-After` handling and a per-provider circuit breaker.
Results are cached in SQLite, by default the top 50 public IPs and 100 domains
are queried, and reverse DNS is bounded and cached for 7 days. Provider status
distinguishes OK, cached, rate-limited, key-rejected and no-data.

### LLM reports

Choose **LM Studio** (local), **OpenAI** or **Anthropic** in
**Settings → LLM & reports**. Local LM Studio reports are generated section by
section to fit small context windows; cloud providers receive one full-context
request. Anthropic models include `claude-opus-4-8` (default),
`claude-sonnet-4-6` and `claude-haiku-4-5`. OpenAI and Anthropic accept an API
key; Anthropic can also use a Claude subscription through Claude Code (see
[LLM subscription mode](#llm-subscription-mode)).

Reports cite saved evidence, include a risk matrix and IOC summary table, and
can be written in 9 languages: US English, Traditional Chinese (zh-tw),
Simplified Chinese (zh-cn), Japanese, Korean, Italian, Spanish, French and
German. Traditional Chinese reports use Taiwan wording, and their section
headings and saved cited summary are written in Traditional Chinese too. A
setting saved by an older release as `Tradition Chinese (zh-tw)` is read as
Traditional Chinese. In the other non-English languages some section headings
can stay in English, and the PDF's own labels are always English.
The context budget is selectable from 10K to 1M tokens with a 50% input ceiling,
or unlimited if you enable it explicitly.

### Exports

- **CSV / JSON** with CSV-injection protection.
- **STIX 2.1** IOC feed from the Integrations API. A corrected indicator gets a
  later `modified` time while `created` stays fixed, so importers keep the correction.
- **ATT&CK Navigator** layers and technique evidence JSON.
- **PDF** with an executive summary, detector findings, risk matrix, IOC table
  and SVG charts, rendered offline by WeasyPrint and marked `TLP:CLEAR`.

---

## Security model

PCAP Hunter treats every capture as hostile input. The defaults are: no
outbound requests, no network inside parsers, no Docker socket in the services
you talk to, and nothing sent to a model that it does not need.

### Network egress policy

New runs default to **Offline**. Choose a policy in **Settings** or for one run
in **Analyze → Upload & configure**. The worker applies the stricter of the run
policy and the saved policy.

| Policy | Reverse DNS | OSINT | Cloud AI and subscription CLI | Local LLM |
| --- | --- | --- | --- | --- |
| **Offline** (default) | Skipped | Skipped | Blocked | Allowed |
| **Intel only** | Allowed (bounded) | Allowed | Blocked | Allowed |
| **Full** | Allowed (bounded) | Allowed | Allowed | Allowed |

Each saved analysis records the effective policy and outbound request counts.
Interactive WHOIS/RDAP lookups, provider tests, model discovery and
subscription checks use the saved policy, then `PCAP_HUNTER_EGRESS_POLICY`, then
**Offline**. **Intel only** allows WHOIS/RDAP, provider tests and local model
probes. Cloud model discovery and subscription checks need **Full**.

OSINT requests do not follow redirects, so a redirect cannot carry an API key
to another origin. Response bodies are capped at 8 MiB, and WHOIS referrals must
resolve to public addresses.

### Isolated parsers and exports

- **Capture analysis.** Each workbench or API capture is parsed in its own
  disposable Docker container with networking disabled, a read-only root
  filesystem and a read-only snapshot of the capture. TShark runs with `-n`,
  Zeek with `ZEEK_DNS_FAKE=1`, and parser children get a scrubbed environment
  and resource limits. If the container cannot start, the job fails; it never
  falls back to host parsing. Enrichment and synthesis happen afterwards in the
  trusted jobs service, as the policy allows.
- **Supporting-capture exports.** A **Packet lineage** download (workbench or
  Integrations API) is also handed to the jobs service. One network-disabled
  container filters a read-only snapshot, removes PCAPNG process metadata,
  recounts the packets and returns `supporting.zip` with `supporting.pcapng`
  and `manifest.json`. Exports are limited to 10,000 packets and 32 MiB. The ZIP
  can be collected once, by the request that asked for it, within 60 seconds of
  completion. Delivery checks the current case, capture identity and, for the
  API, the original full-scope credential again. Disconnecting cancels the
  export. The jobs service keeps one worker for exports on top of its analysis
  workers. Up to four exports can be outstanding at once, two per API key or
  for the workbench. When that limit is reached, or the export worker does not
  pick the request up within 10 seconds, the download returns
  `503 supporting_export_busy`; try again shortly.
  [Supporting PCAP export](docs/API.md#supporting-pcap-export)
- **Agent captures** use a separate offline launcher and never run enrichment or synthesis.
- **Who holds the Docker socket.** Only `pcap-hunter-jobs` and
  `pcap-hunter-agent-worker` mount it. The UI, API and parser containers have
  none. Those two services have Docker administration rights even with a
  read-only socket mount, and parser containers share the host kernel.

The saved receipt `capture_metrics.egress.capture_execution` records
`container` or `in-process`, and isolated jobs record the snapshot's SHA-256 and
size. Host development can opt into in-process parsing (see
[Running the jobs service](#running-the-jobs-service)); the receipt then
records `capture_metrics.egress.isolation` as `none`, shown in Reports under
**Network egress**.

### What reaches a model

Report prompts are built from sanitized evidence. URLs keep their scheme, host,
path and short readable parameter names. Credentials, query values, fragments
and token-shaped parameter names are removed. Provider errors log only the
error kind, status and request ID. Rendered reports defang links and replace
images with `[image omitted]`, so opening a report cannot trigger outbound
requests. Oversized or pathological narratives fall back to wrapped plain text.

### Subscription CLI lockdown

Subscription mode runs the signed-in Claude Code CLI only after `claude --help`
confirms it supports the lockdown options. Each run uses `-p` with
`--tools ""`, `--restricted`, `--safe-mode`, `--strict-mcp-config`,
`--setting-sources ""`, `--disable-slash-commands` and
`--no-session-persistence`, with claude.ai account connectors disabled
(`ENABLE_CLAUDEAI_MCP_SERVERS=false`). It starts in an empty temporary directory with an allow-listed
environment, so API-key variables such as `ANTHROPIC_API_KEY` and
`OPENAI_API_KEY` are not passed. Only a single-turn result is accepted. Codex
fails closed: no tool-free Codex profile is verified, so it refuses before
receiving evidence. Details: [LLM subscription mode](#llm-subscription-mode).

### Privacy view

Add `?privacy=1` to any workbench address. The page then replaces IP addresses,
hostnames, URLs, email addresses, MAC addresses, capture filenames, paths,
hashes, case IDs, case titles and notes, organizations, cities, countries and
the home location with numbered labels such as `[IP 01]`. Map coordinates are
zeroed: the world map places each destination on one fixed point for its
continent and leaves out the home anchor. The same value keeps the same label on
every page for the session. Some views are hidden instead: the Full report and
the PDF, the AI threat report's narrative and claim statements, the Markdown
report download, process identities, report citation details and agent
credential creation. Prose written by a model or an analyst is withheld whole,
not masked by pattern, so **Export dashboard** writes `[NARRATIVE REDACTED]` in
its place. The same holds for text an analyst or a rule author saved with the
analysis: an ATT&CK hypothesis's analyst note becomes `[NOTE REDACTED]`, and a
YARA match's rule metadata (its description, author and any custom keys) becomes
`[RULE METADATA REDACTED]`, while the rule name, tags and match counts stay.
Saved detector evidence is shown by its place in the saved schema: a field the
schema does not list is withheld, an ATT&CK disposition other than `unreviewed`,
`confirmed` or `dismissed` becomes `[DISPOSITION REDACTED]`, and a local path, a
rule file name or a free-form key becomes one whole label. This applies equally
to a large record that was saved in parts. Privacy view never changes a number,
a total or how many entries a list or a count map has: names the pipeline itself
writes (alert and severity names) stay as saved, and two different names never
share a label. A case ID or a file hash (MD5, SHA-1 or SHA-256) that the
analysis holds in a field of its own gets the same label wherever else it
appears: in a rule name or tag, a finding's title, a notice message, an
indicator's context or a DNS name, in any letter case and whatever characters
stand around it, underscores and letters included — with known limits: only
complete literal hex digests are matched (Base64, space-separated and partial
digests stay visible), and an ID shorter than four characters is replaced only
where no letter or digit stands beside it (so short IDs inside alphanumeric
words stay visible). Only the ID or hash is replaced and the rest of the text
stays; a count name that holds one becomes one whole label. Identifiers are
taken only from the application's own ID and hash fields, never from free text
or rule metadata.
Privacy view is a display mode for screenshots and design handoffs;
it does not change saved data, and edits made in it never save placeholders as
settings.

### Secrets and the browser

Saved provider keys are encrypted with a random key in the
`pcap-hunter-config-keys` volume and are write-only in the browser. Changing a
provider's base URL to another host clears its key. The workbench sends strict
security headers, including a CSP that forbids framing and remote loads.
Keep the workbench and API on loopback.

---

## Upgrade notes

Read [CHANGELOG.md](CHANGELOG.md) for the full list. Before any upgrade:

1. **Back up first.** Suspend submissions, let queued and running agent jobs
   finish, stop the writers and back up the data bind (`./data` by default)
   together with the `pcap-hunter-home` and `pcap-hunter-config-keys` volumes.
   The full order is under [Backups](#backups-and-restores).
2. **Database migrations are automatic and one-way.** The case database is
   upgraded in place when the new services start. This release moves it to
   schema version 9, which adds per-attempt `jobs.stage_outcomes` on top of
   earlier schema changes (including the short-lived table for isolated export
   results). A build that only knows an older schema (including schema version
   8) refuses to open a newer database (`UnsupportedSchemaVersion`), so an
   image-only rollback needs the pre-upgrade backup.
3. **Run one broker version at a time.** Stop the old `pcap-hunter-jobs` and
   `pcap-hunter-api` services before starting the new ones. `docker compose up -d`
   does this when it recreates them. Deploy the UI, API and jobs service from the
   same build, because they share the case database and the job protocol.
4. **Use the new `docker-compose.yml`.** The jobs service now mounts the agent
   input volume read-only so exports can read saved agent captures. Compose
   also requires `DOCKER_GID` and has no root-group fallback.
5. **Size for one more parser container.** Supporting-capture exports now run in
   their own network-disabled container on a reserved export worker, so the jobs
   service can run one container more than its analysis worker count (see
   [Running the jobs service](#running-the-jobs-service)).
6. **Expect some changed verdicts.** Captures whose only risk evidence was an
   OSINT provider verdict now show LOW; the saved provider verdict is still in
   **Investigate → Threat intel**.
7. **Old bookmarks keep working.** Dashboard chart anchors and the old Analyze,
   Investigate, Reports and Settings addresses redirect to the new sub-pages.

---

## Installation

### Option A — Docker (recommended)

Docker is the canonical build-and-verify path. Use the [Quick start](#quick-start)
commands, or the [prebuilt image guide](docs/install-prebuilt-image.md) to pull a
signed `linux/amd64` + `linux/arm64` release from GHCR with SLSA provenance and
CycloneDX SBOM attestations.

```bash
make docker-up        # build + start the workbench → http://localhost:8501
make docker-verify    # format + lint + full test suite inside the image
make docker-down      # stop Compose services
```

Compose notes:

- **Data directory.** `./data` is mounted at `/app/data`, so captures, carved
  files, saved Zeek previews and the case database live on the host. Put YARA
  rules under `./data/yara_rules`. Set `PCAP_HUNTER_DATA_BIND` to use another
  host directory.
- **Linux ownership.** Containers run as `uid 1000` (`gid 1000`). On Linux, the
  data directory must exist and be writable by `uid 1000` before Compose starts,
  for example `mkdir -p ./data && sudo chown -R 1000:1000 ./data`.
- **Docker socket group (`DOCKER_GID`).** The jobs service and the agent
  launcher join the socket's group. Compose refuses to start without
  `DOCKER_GID`. `make docker-up` looks it up; `make docker-down` needs neither the
  group nor the image. A `.env` file beside `docker-compose.yml` also works.
- **Uploads.** The workbench (`POST /api/ui/uploads`) and API
  (`POST /api/v1/pcaps`) stream uploads directly into `./data/api_uploads`
  (`/app/data/api_uploads` in Compose). To use another directory, see
  [Customize the Compose upload directory](#customize-the-compose-upload-directory).
  Agent submissions (`POST /api/v1/agent/captures`) are parsed by Starlette
  first: small ones stay in memory and larger ones spool to `TMPDIR`
  (`/app/upload-tmp`, the `pcap-hunter-upload-tmp` volume). The copy into the
  upload directory is capped at the smaller of `PCAP_HUNTER_API_MAX_PCAP_BYTES`
  and 100 MiB, but the spool can be larger.
- **Staging.** The jobs service stages one capture snapshot per active analysis
  in the disk-backed `pcap-hunter-job-input-staging` volume and moves bounded
  results through the `pcap-hunter-job-staging` tmpfs volume. Both are temporary.
  Use Docker Engine API 1.47 or newer with the default seccomp profile.
- **Saved data.** Compose sets `PCAP_HUNTER_PRESERVE_SAVED_DATA=1`, which only
  stops the API's hourly clean-up from expiring saved cases. Raw uploads and
  carved files keep their own retention windows (see [Data and retention](#data-and-retention)).
- **LM Studio** on the host is reachable at `http://host.docker.internal:1234/v1` (`LM_BASE_URL`).
- **Subscription mode** reaches the host helper at `http://host.docker.internal:28765`;
  start it with `make subscription-bridge`.
- **Integrations API.** `pcap-hunter-api` serves port 8000 from the same image.

#### Customize the Compose upload directory

Give the UI and API the same absolute container path with a Compose override.
An exported variable or `.env` entry alone leaves the stock services on the
default. Save this as `compose.uploads.yml` beside `docker-compose.yml`:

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

Use both files for later Compose commands. For a path outside `/app/data`, add
the same mount at the same container path on `pcap-hunter-ui`,
`pcap-hunter-api` and `pcap-hunter-jobs`, give `uid 1000` write access, and
include it in backups.

### Option B — Host install (development and the legacy UI)

> This is not the supported way to run the workbench. Use Docker or a prebuilt
> image. For host development, `make run-web` serves the same React workbench
> and needs Node.js/npm on top of this install.

`scripts/install.py` detects your OS and package manager, installs the system
tools and Python packages, then checks everything:

```bash
git clone https://github.com/ninedter/pcap-hunter.git
cd pcap-hunter
python3 scripts/install.py
make run-web          # React workbench on 127.0.0.1:8501, in-process parsing
```

| Platform | Manager | System packages |
| --- | --- | --- |
| macOS | `brew` | `wireshark` (tshark + capinfos), `zeek`, `yara`, and `pango` + `glib` + `cairo` for PDF export |
| Linux | `apt-get` | `tshark`, `zeek`, `yara`, `libpcap0.8` and the WeasyPrint libraries (`libpango-1.0-0`, `libpangocairo-1.0-0`, `libpangoft2-1.0-0`, `libharfbuzz0b`, `libcairo2`, `libgdk-pixbuf-2.0-0`, `shared-mime-info`, `fonts-dejavu-core`); other distributions get dnf/pacman hints |
| Windows | `winget` → `choco` → `scoop` | Wireshark and YARA. Zeek has no native Windows build; use Docker or WSL2 |

The installer pip-installs `requirements.txt` (runtime, development and legacy
inputs). For a runtime-only install with the system tools already present, use
`python3 -m pip install -r requirements-runtime.txt`. Python 3.13 is the
supported version; the image, CI and hash-pinned locks target it.
`weasyprint`, `yara-python` and `streamlit` are optional, and the app degrades
without them.

| Platform | Command |
| --- | --- |
| macOS / Linux | `make install` |
| Windows (PowerShell) | `.\scripts\install.ps1` |
| Any | `python3 scripts/install.py` |

```text
python3 scripts/install.py              # full install + verification
python3 scripts/install.py --check-only # dependency check only
python3 scripts/install.py --skip-system # Python packages only
python3 scripts/install.py --skip-python # system tools only
python3 scripts/install.py --dry-run    # print commands without running them
python3 scripts/install.py --yes        # non-interactive
```

Check an install with `make doctor` (macOS/Linux) or
`python3 scripts/install.py --check-only`. On Windows, run the full pipeline in
Docker (`make docker-up`, or `docker compose up --build` with `DOCKER_GID=0` on
Docker Desktop) or inside WSL2 Ubuntu.

**Legacy Streamlit UI.** `make run` starts the older Streamlit interface on a
host with no Docker socket. It is an optional extra outside the runtime image:
`pip install -e '.[legacy]'`. Its manual is [docs/en/USER_MANUAL.md](docs/en/USER_MANUAL.md).

**Offline CLI.** After `pip install -e .`, `pcap-hunter analyze capture.pcap`
analyzes a capture without a server and writes JSON to stdout
(`--packet-limit`, `--no-zeek`, `--no-carve`, `--case-id`). It needs a host with
no Docker socket and does not save a case. `pcap-hunter web`, `pcap-hunter api`
and `pcap-hunter agent-supervisor` start the services.

---

## Operating the services

### Running the jobs service

Compose runs one `pcap-hunter-jobs` service for both the workbench and the API
(`PCAP_HUNTER_JOBS_MODE=external`). A standalone server embeds the jobs service
by default. To run the workbench and API as separate host processes, set
`PCAP_HUNTER_JOBS_MODE=external` on both and run
`PCAP_HUNTER_JOBS_MODE=external make run-jobs` once from the same checkout. All
three must share the case database, capture paths and egress settings.
Configure runtime credentials and subscription-bridge access on the jobs process.

Workers default to `PCAP_HUNTER_CAPTURE_EXECUTION=container`. A standalone
Docker worker needs `PCAP_HUNTER_JOB_IMAGE` (a trusted local runtime image) and
`PCAP_HUNTER_JOB_STAGING` (an existing private directory the Docker daemon can
read). `PCAP_HUNTER_JOB_INPUT_STAGING` sets a separate input directory.

Each analysis worker runs one parser container at a time, and one extra worker
is reserved for supporting-capture exports. Size the Docker host for the worker
count plus one container. The worker count is `PCAP_HUNTER_API_WORKERS`, or by
default half the CPUs available to the jobs service, and no more than one per
1.5 GiB of its memory limit.

`make run-web`, `make run-jobs`, `make run-api` and `make run-api-dev` set
`PCAP_HUNTER_CAPTURE_EXECUTION=in-process` for host development. This allows a
Docker socket only for Python running natively on macOS or Windows. On Linux,
including inside containers, a configured or visible Docker socket blocks
in-process parsing at startup and before every parser command. In-process mode
logs a warning at startup and for each capture, and exports run locally too.

At the job deadline the worker stops the parser and can recover valid partial
evidence from completed checkpoints. Abandoned containers and staging
directories are reconciled by deployment and attempt. If the external service
is down, submitted jobs stay in SQLite as **Waiting for jobs service** until a
worker claims them.

### Data and retention

**Settings → Data & retention** shows counts; the browser never deletes data. To
delete a case, use `DELETE /api/v1/cases/{case_id}` on the Integrations API with
a `full`-scope key. A running job blocks deletion with `409`.

The Integrations API runs an hourly clean-up. It runs **only** in
`pcap-hunter-api`, so a deployment without the API has no hourly clean-up of old
uploads, cached PDFs or finished jobs.

| Category | Variable | Default |
| --- | --- | --- |
| Saved cases | `PCAP_HUNTER_CASE_TTL_DAYS` | `0` (forever) |
| Uploaded captures | `PCAP_HUNTER_CAPTURE_TTL_DAYS` (falls back to `PCAP_HUNTER_API_PCAP_TTL_DAYS`) | 7 days |
| Carved files | `PCAP_HUNTER_CARVED_TTL_DAYS` (falls back to `PCAP_HUNTER_API_ARTIFACT_TTL_DAYS`) | 30 days |
| Cached PDFs, finished jobs | `PCAP_HUNTER_API_ARTIFACT_TTL_DAYS`, `PCAP_HUNTER_API_JOB_TTL_DAYS` | 30 days |
| Host Zeek run directories | fixed | 7 days |

`0` keeps a category forever. Carve runs also prune expired carved directories,
so set the same `PCAP_HUNTER_CARVED_TTL_DAYS` on `pcap-hunter-api` and
`pcap-hunter-jobs`. Isolated jobs discard full Zeek logs at the end of each run;
bounded samples, JA3/JA3S records, correlations, timelines and IOCs stay in SQLite.

### Backups and restores

1. Suspend submissions.
2. Keep `pcap-hunter-api` and `pcap-hunter-agent-worker` running until every
   queued and running agent job is `done`, `failed` or `cancelled`. Check with
   `GET /api/v1/agent/jobs/{job_id}` and an agent key that has `jobs:read`.
3. Stop the UI, API, agent launcher and other writers. Let `pcap-hunter-jobs`
   drain and stop (its stop grace period is 35 minutes).
4. Back up the data bind and the `pcap-hunter-home` and `pcap-hunter-config-keys`
   volumes together. Restore all three before starting any service.

The case database keeps up to four supporting-capture ZIPs (up to 33 MiB each)
until they are collected or expire. A backup of the database or its WAL file can
contain those packet bytes even after the downloads expire, so protect backups
as capture evidence.

---

## Configuration

- Defaults: `app/config.py`. Saved settings: `~/.pcap_hunter_config.json`, managed by `ConfigManager`.
- Saved keys are encrypted with a random key file. Set `PCAP_HUNTER_CONFIG_KEY_FILE`
  to keep it outside the config directory, and back up both together.
- Environment overrides for OSINT keys: `OTX_KEY`, `VT_KEY`, `ABUSEIPDB_KEY`, `GREYNOISE_KEY`, `SHODAN_KEY`.
- LLM default: LM Studio at `http://localhost:1234/v1`.
- YARA: leave the directory blank to use `data/yara_rules/` when it exists.
- The settings API rejects `cfg_zeek_bin` and `cfg_tshark_bin` with HTTP 422;
  the runtime finds the parsers itself.

### LLM subscription mode

Anthropic reports can use your Claude subscription. Install Claude Code on the
host and sign in. In **Settings → LLM & reports**, choose **Anthropic**, set
**Authentication** to **Subscription**, optionally enter a model alias (`opus`,
`sonnet` or `fable`; blank uses the CLI default) and select
**Check subscription**. Subscription reports need the **Full** egress policy.

Codex subscription reports are unavailable until a tool-free Codex profile is
verified. On codex-cli 0.174.0, `unified_exec` stays enabled even when every
listed feature is disabled. A ChatGPT login still shows in the status check with
`ready: false`.

PCAP Hunter never reads or stores subscription credentials; the CLI uses its
own login, and an exported `CLAUDE_CODE_OAUTH_TOKEN` is passed through
untouched. A CLI signed in with an API key or a Console or cloud-provider login
is refused, so subscription mode never bills an API account. On a headless host,
run `claude setup-token` and export the `CLAUDE_CODE_OAUTH_TOKEN` it prints in
the shell that starts the helper.

- **Docker:** run `make subscription-bridge` on the host. The helper listens on
  `127.0.0.1:28765` and the containers reach it at `http://host.docker.internal:28765`.
- **Host install:** no helper is needed; the CLI runs locally.
- **Linux Docker:** bind the helper to the Docker bridge so `host.docker.internal`
  reaches it: `make subscription-bridge ARGS="--host 172.17.0.1"`. The bearer
  token is still required.
- **Moved data directory:** with `PCAP_HUNTER_DATA_BIND`, start the helper with
  `make subscription-bridge ARGS="--token-file <data dir>/.subscription-bridge-token"`.

The helper requires a bearer token stored in `data/.subscription-bridge-token`
(created automatically, mode `0600`) and rejects any request with an `Origin`
header, so a web page cannot call it. Update and restart the helper with the app.

Variables: `PCAP_HUNTER_SUBSCRIPTION_BRIDGE_URL` (Compose default
`http://host.docker.internal:28765`; blank runs the CLI locally),
`PCAP_HUNTER_SUBSCRIPTION_BRIDGE_TOKEN` / `PCAP_HUNTER_SUBSCRIPTION_BRIDGE_TOKEN_FILE`,
and `PCAP_HUNTER_CLAUDE_BIN` / `PCAP_HUNTER_CODEX_BIN`.

Check each provider's terms:

- Anthropic does not allow third-party apps to offer Claude.ai login, but does
  not prevent you from signing in to the unmodified Claude Code with your own
  subscription ([legal and compliance](https://code.claude.com/docs/en/legal-and-compliance)).
- OpenAI recommends API keys for automation ([Codex authentication](https://developers.openai.com/codex/auth)).
- Gemini is not supported: its CLI terms forbid third-party use of its login
  ([terms](https://github.com/google-gemini/gemini-cli/blob/main/docs/resources/tos-privacy.md)).

### Key thresholds

Detector thresholds come from the `default` detection profile,
`config/detection-profiles/default.yaml`. The detection constants that
`app/config.py` lists in `INFORMATIONAL_ONLY_CONSTANTS` are read by no code, so
editing them changes nothing.

| Setting | Default | Purpose |
| --- | --- | --- |
| DGA | Finding at score ≥ 0.5; candidate above 0.3 | Each label is scored on letter pairs, vowel balance, consonant runs, digits, hex form and length; labels of 10+ characters also score when their entropy exceeds 0.9 of the maximum. Labels under 6 characters are not scored |
| Fast flux | Finding at score ≥ 0.5; candidate above 0.2 | More than 10 unique IPs adds 0.30 (more than 5: 0.20; more than 3: 0.10); a TTL under 60 s and more than 2 address changes a minute add 0.25 each. IP count alone cannot reach 0.5 |
| Flow asymmetry | ≥ 1 MB outbound; flagged at score ≥ 0.4 | Exfiltration candidate. A 5:1, 10:1 or 100:1 ratio scores 0.15, 0.30 or 0.50; more than 10 MB or 100 MB outbound adds 0.15 or 0.30 |
| C2 common ports | 4444, 5555, 6666, 7777, 8888, 9999, 1337, 31337 | Port-anomaly list |
| TShark field parsing | 200,000 packets | Default parse cap (`0` = unlimited) |
| Zeek analysis rows | 200,000 per log | `dns`, `ssl`, `x509`, `http`, `notice` and `files`; `conn` is read to the same cap to link flows to Zeek connections |
| Flow samples | 5,000 per flow | True totals stay exact |
| Job deadline | 1,800 s | Partial results kept |
| Subprocess timeouts | Zeek 600 s; parsing 900 s; counting 120 s; carving and TLS 300 s | Bounded tool calls |

---

## Integrations API

A FastAPI service on port 8000 lets SOAR, SIEM and scripts submit captures,
poll jobs, fetch cases and PDF reports, and pull IOC feeds (JSON, CSV and
STIX 2.1). It shares the pipeline, jobs service, case database and settings with
the workbench. Integration keys (`phk_`) are managed through authenticated admin
endpoints such as `POST /api/v1/admin/keys`; bootstrap keys come from
`PCAP_HUNTER_API_KEY` and `PCAP_HUNTER_FEED_KEY`. Uploads are streamed and
validated before queueing, and a failed submission removes its files and
provisional case. Agent uploads and JSON bodies are authenticated before they are read.

```bash
make run-api     # host development on 127.0.0.1:8000, in-process parsing
make smoke-api   # end-to-end smoke test against the local API
curl http://localhost:8000/healthz
```

In Compose, start it with the rest of the project, with `DOCKER_GID` exported
(see [Quick start](#quick-start)).

Reference: **[docs/API.md](docs/API.md)** (generated from OpenAPI) and
**[docs/api/README.md](docs/api/README.md)** (SIEM and SOAR guides).

---

## Agent access

**Settings → Agent access** creates an expiring `pha_` credential limited to
selected cases and actions (seven days by default). Agents can page through
saved evidence and flows, cite immutable snapshots, submit captures to an
isolated offline worker and add investigation drafts for analyst review. Agent
credentials cannot manage keys, change settings, delete cases or choose a model
endpoint.

A local stdio MCP adapter (`python -m app.agents.mcp`, official MCP Python SDK
2.3.0) runs inside the API container and uses the same authenticated API. There
is no remote MCP endpoint. See [Agent usage and setup](docs/AGENT_USAGE.md)
([繁體中文](docs/zh-TW/AGENT_USAGE.md)) and the
[implementation and release plan](docs/AGENTIC_RELEASE_PLAN.md).

---

## Architecture

```text
app/
├── agents/       # Case-scoped agent routes, stdio MCP adapter, trusted launcher, spool
├── analysis/     # Correlation, flow analysis, narration, capture visibility
├── api/          # Integrations API: routers, key auth, rate limits, IOC feed, GC
├── contracts/    # Versioned persistence blobs and Pydantic UI contracts
├── database/     # SQLite connection, user_version migrations, focused stores
├── detectors/    # Detector registry and analysis profiles
├── llm/          # LLM clients, provider dispatch, subscription CLI and bridge
├── pipeline/     # 10-stage pipeline; runner.py is the headless entry point
├── reports/      # PDF and HTML report generation, SVG charts
├── security/     # Egress policy, parser guards, sanitization, hardened HTTP
├── services/     # Jobs service and worker, capture and export isolation, settings, paths, lineage
├── threat_intel/ # MITRE ATT&CK mapping
├── web/          # Workbench FastAPI app, launch token, built React assets
├── ui/           # Optional legacy Streamlit interface
├── utils/        # Export helpers, GeoIP, config, retention, STIX
├── cli.py        # pcap-hunter command
└── main.py       # Optional legacy Streamlit entry point

web/              # React 19 + Vite workbench, unit tests and Playwright/axe smokes
docker/           # Runtime verifier and native component manifest
scripts/          # Installer, dependency check, smoke test, doc and benchmark tools
tests/            # Python tests, API tests, acceptance scripts and fixtures
```

Compose runs four services from one image: `pcap-hunter-ui` (8501),
`pcap-hunter-api` (8000), `pcap-hunter-jobs` and `pcap-hunter-agent-worker`.

---

## Development

Always run Python tests with `PYTHONPATH=.`.

```bash
make verify          # Ruff format check, Ruff + scoped mypy, full pytest with a 66% coverage floor
make test            # pytest with coverage
make test-pdf        # PDF and chart tests
make lint            # ruff check . and mypy app/pipeline app/api
make format          # ruff format .
make docker-verify   # the same gate inside the image (build-shaped changes)
```

Frontend, from `web/`:

```bash
npm ci
npm run dev           # Vite dev server
npm run build:web     # production bundle (what the image ships)
npm run test:ui       # node --test
npm run test:unit     # Vitest + Testing Library
npm run typecheck:ui  # generated OpenAPI types + TypeScript checkJs
npm run test:e2e      # Playwright + axe against the FastAPI-served build
```

`make web-build` builds the bundle and copies it into `app/web/static/`;
`make run-web` then serves it on `127.0.0.1:8501`.

Use production-shaped test data: real dataclasses, DataFrames and verbatim tool
output rather than simplified dictionaries. `tests/test_pdf_integration.py` shows
the pattern. A new PDF section or chart needs matching integration and chart
tests.

### CI

The required `test` check combines `quick` (locks, workflows, Ruff, mypy, doc
links, rendered API docs and frontend build, unit tests and contract types) and
`python-fast` (OpenAPI and contract drift plus the fast Python suite). Native
amd64 and arm64 jobs build the image, run the full suite and isolation
acceptance, and scan it with Trivy; HIGH and CRITICAL findings fail them.
Corpus, benchmark and Playwright/axe jobs report separately.

### Container security maintenance

The runtime uses signed packages from the public Wolfi repository; Debian is
used only in the isolated Node build stage. TShark 5.0.0 and Zeek 9.0.1 LTS are
compiled from checksum-pinned sources listed in
[`docker/native-components.json`](docker/native-components.json).
`docker/verify_runtime.py` checks native versions and XML library linkage during
every build. CI keeps the scan, SBOM and component manifest. Wolfi is a rolling
distribution, so rebuild and rescan before each release. A clean scan covers
known advisories only.

### Make targets

| Target | What it does |
| --- | --- |
| `make install` / `install-system` / `install-python` | Full install, system tools only, Python packages only |
| `make doctor` / `make check-deps` | Check dependencies |
| `make run-web` | Build the frontend and serve the workbench on `127.0.0.1:8501` (in-process parsing) |
| `make run-api` / `make run-api-dev` | Integrations API on `127.0.0.1:8000` (dev adds `--reload`) |
| `make run-jobs` | Shared jobs service for external jobs mode |
| `make run` | Legacy Streamlit UI |
| `make web-build` | `npm ci` + `npm run build:web`, copied into `app/web/static/` |
| `make test` / `make test-pdf` / `make verify` | Tests, PDF tests, pre-commit gate |
| `make lint` / `make format` | Ruff + scoped mypy / Ruff format |
| `make docker-build` / `make docker-up` / `make docker-down` | Build the image, start the workbench, stop Compose |
| `make docker-verify` | Full gate inside the image |
| `make smoke-api` | API smoke test |
| `make subscription-bridge` | Host helper for Claude subscription reports from Docker |
| `make lock` / `make lock-check` | Recompile the uv locks / fail on drift |
| `make fix-permissions` | Grant macOS BPF capture permissions |
| `make clean` | Remove caches |

### Dependency locks

Container builds install only from three hash-pinned locks compiled by
[`uv`](https://docs.astral.sh/uv/) for Python 3.13:

| Lock | Compiled from | Used by |
| --- | --- | --- |
| `requirements.lock` | `requirements-runtime.txt` | runtime image |
| `requirements-test.lock` | runtime + `requirements-dev.txt` + `requirements-legacy.txt` | test image, CI |
| `requirements-build.lock` | `requirements-build.txt` | build tools, hash-pinned uv |

`make lock` recompiles them after you change an input range and keeps existing
pins where allowed. To move one package, run the command in the lock's header
with `--upgrade-package <name>`. `make lock-check` works in `tmp/lock-check/`
and fails on any difference. Verify lock changes with `make docker-verify`.

### Regenerating doc screenshots

Tour images 01–17 come from the Docker-hosted workbench in privacy view using
[`tests/fixtures/docs_tour.pcap`](tests/fixtures/docs_tour.pcap) (generated by
[`tests/fixtures/_make_docs_tour.py`](tests/fixtures/_make_docs_tour.py)).
Because `docs_tour.pcap` uses real public resolver addresses so the world map
has destinations to draw, analyze it only with the default **Offline** egress
policy. A separate data directory and Compose project keep local cases, saved
settings, keys and caches out of the images. The docs stack uses port 8501, so
stop any running instance first.

```bash
DOCS_DATA="$(mktemp -d)"
cp tests/fixtures/docs_tour.pcap "$DOCS_DATA/docs_tour.pcap"
# Linux only: give container uid 1000 access to the private directory.
#   sudo chown -R 1000:1000 "$DOCS_DATA"
export COMPOSE_PROJECT_NAME=pcap-hunter-docs   # fresh settings and key volumes
PCAP_HUNTER_DATA_BIND="$DOCS_DATA" make docker-up
# Analyze docs_tour.pcap under the default Offline egress policy, then open each
# tour page with ?privacy=1 in a 1440 × 1000 viewport and capture it.
DOCKER_GID=unused docker compose -p pcap-hunter-docs down -v   # removes only the docs project's volumes
```

The Compose volumes have no fixed names, so this project gets its own
`pcap-hunter-docs_*` volumes, and the jobs service names its staging volumes
after `COMPOSE_PROJECT_NAME` too. Check with `docker volume ls` before you
capture. Never run `down -v` without `-p pcap-hunter-docs`: in a shell without
`COMPOSE_PROJECT_NAME` it would delete the normal deployment's volumes.

Privacy view hides the Full report and process identities, so images 18–23
are taken in normal view from a second, fully synthetic pair:
[`tests/fixtures/docs-workstation.pcapng`](tests/fixtures/docs-workstation.pcapng)
and [`tests/fixtures/docs-server.pcapng`](tests/fixtures/docs-server.pcapng),
written by
[`tests/fixtures/_make_docs_process_pair.py`](tests/fixtures/_make_docs_process_pair.py).
Its addresses are RFC 5737 documentation addresses and its process names are
invented. `tests/test_docs_process_fixture.py` checks that the generator
reproduces the committed files. After taking the first docs stack down, start a
second one with the commands above, on port 8501 with
`COMPOSE_PROJECT_NAME=pcap-hunter-docs`, and copy only this pair into a new
`DOCS_DATA` directory. Tear it down the same way, with
`DOCKER_GID=unused docker compose -p pcap-hunter-docs down -v`. Upload both
files in one batch under **Offline** with **Generate AI threat report**
unchecked. That makes one case with two analyses. The workbench opens the
analysis that finished last, so before images 20, 21 and 23 choose
`docs-workstation.pcapng` under **Investigate → Saved analysis** if it is not
already selected. The choice is kept in the page address as `?analysis_id=…`;
keep that parameter when you open a fresh tab. Then capture, in a 1440 × 1000
viewport without `?privacy=1`:

- 18 and 19: **Visualizations → Process connections**, at the default view and
  with one workstation process expanded to a PID and a port selected.
- 20: **Findings**, with a **By process** instance selected.
- 21: **Investigate → Raw data** for `browser · PID 4388`. On **Findings**,
  select that **By process** instance and click **View destinations on map**.
  Under **Other flow endpoints**, choose `192.0.2.20`, click **Open 4 matching
  flows**, and select the flow `192.0.2.10 → 192.0.2.20`. Supporting frames
  appear only on a Raw data view opened for one process.
- 22: the **Packet lineage** dialog of a supporting frame on that page.
- 23: **Reports → Full report**.

The process map keeps its layout in browser session storage, so start each image
in a fresh tab. Privacy view withholds report narratives and claim statements,
but masks other values by pattern, so single-label host names and other free
text can still slip through, and images 18–23 have no masking at all. No
automated check covers these images: read every visible string in each image in
`docs/images/workbench-v3/` before committing it.
`scripts/capture_screenshots.py` is for the legacy Streamlit manual only.

---

## Documentation

- **[Workbench manual (English)](docs/en/workbench-manual.md)** · **[工作台使用手冊 (繁體中文)](docs/zh-TW/workbench-manual.md)**
- **[Install the prebuilt image](docs/install-prebuilt-image.md)** · **[預先建置映像檔安裝指南](docs/zh-TW/install-prebuilt-image.md)**
- **[Integrations API reference](docs/API.md)** — routes, schemas, authentication, configuration
- **[API integration guides](docs/api/README.md)** — SIEM and SOAR recipes
- **[Agent usage and MCP setup](docs/AGENT_USAGE.md)** · **[代理程式操作說明](docs/zh-TW/AGENT_USAGE.md)**
- **[Agentic implementation and release plan](docs/AGENTIC_RELEASE_PLAN.md)**
- **[Legacy Streamlit manual](docs/en/USER_MANUAL.md)** · **[舊版使用手冊](docs/zh-TW/USER_MANUAL.md)**
- **[Changelog](CHANGELOG.md)**
- **[繁體中文 README](docs/zh-TW/README.md)**

---

## License

[MIT License](LICENSE).
