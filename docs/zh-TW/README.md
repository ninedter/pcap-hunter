# PCAP Hunter

[![CI](https://github.com/ninedter/pcap-hunter/actions/workflows/ci.yml/badge.svg)](https://github.com/ninedter/pcap-hunter/actions/workflows/ci.yml)
[![Version: v3.2.0](https://img.shields.io/badge/version-v3.2.0-2563eb.svg)](../../CHANGELOG.md#320---2026-12-11)
[![Python 3.13](https://img.shields.io/badge/python-3.13-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](../../LICENSE)

> **[English README](../../README.md)**

**PCAP Hunter** 是針對封包擷取檔的威脅獵捕工作台。上傳 `.pcap` 或 `.pcapng`
檔案後，它會執行 **Zeek** 與 **TShark**、套用一組網路偵測器，並把結果保存為
案件，供您搜尋、串連與匯出。選用的 OSINT 查詢與選用的 **LLM** 報告都建立在同一份
已儲存的證據上。封包分析、發現與匯出都能離線使用，不需要 LLM 或 OSINT 金鑰。

本工具適合 SOC 分析師、威脅獵捕人員與事件應變人員，協助他們從擷取檔走到經過
驗證的發現與交付成果：報告、IOC 摘要、STIX 套件或 ATT&CK 圖層。它在您自己的
電腦上執行；支援的部署方式會將工作台與 API 綁定在本機回送位址（loopback），供
單一受信任的操作者使用。

本文件依據目前的原始碼撰寫。尚未納入正式版本標記的變更列在變更記錄的
[Unreleased](../../CHANGELOG.md#unreleased) 一節；以較早版本標記建置的發佈映像檔
不包含這些變更。

![PCAP Hunter Dashboard 的隱私檢視畫面](../images/workbench-v3/03-dashboard.png)

> 本儲存庫的截圖都在工作台的隱私檢視中擷取。截圖前，位址、主機名稱、案件內容、
> 擷取檔名、機密、電子郵件、本機路徑與精確位置都會替換成 `[IP 01]`、
> `[HOST 01]`、`[CAPTURE 01]` 等標籤。唯一的例外是圖 18 至 23：這些畫面以一般
> 檢視模式擷取自合成的擷取檔組，因為隱私檢視會隱藏行程身分。

📖 **[工作台使用手冊（繁體中文）](workbench-manual.md)** | **[Workbench manual (English)](../en/workbench-manual.md)** | **[預先建置映像檔安裝指南](install-prebuilt-image.md)** | **[變更記錄（英文）](../../CHANGELOG.md)**

---

## 目錄

- [快速開始](#快速開始)
- [視覺導覽](#視覺導覽)
- [分析內容](#分析內容)
- [安全模型](#安全模型)
- [升級注意事項](#升級注意事項)
- [安裝](#安裝)
- [服務維運](#服務維運)
- [設定](#設定)
- [整合 API](#整合-api)
- [代理程式存取](#代理程式存取)
- [系統架構](#系統架構)
- [開發](#開發)
- [說明文件](#說明文件)
- [授權條款](#授權條款)

---

## 快速開始

Docker 是執行工作台的支援方式。映像檔已包含經過測試的 Zeek、TShark、Python 與
PDF 相依套件，主機上只需要 Docker。

```bash
git clone https://github.com/ninedter/pcap-hunter.git
cd pcap-hunter
make docker-up        # 建置映像檔，再啟動工作台與其工作服務
```

在 Linux 上，執行 `make docker-up` 前請先執行 `mkdir -p ./data && sudo chown -R 1000:1000 ./data`：
容器以 uid 1000 執行，需要可寫入的 `./data`（請見[方案 A — Docker](#方案-a--docker建議)）。

開啟 <http://localhost:8501>。第一次建置會從原始碼編譯 Zeek 與 TShark，可能需要
數十分鐘。若要略過編譯，可改為拉取已簽署的多架構發佈映像檔，請見
**[預先建置映像檔安裝指南](install-prebuilt-image.md)**。

`make docker-up` 會啟動 `pcap-hunter-ui` 及其相依的 `pcap-hunter-jobs` 服務。若也要
執行整合 API（8000 連接埠）與代理程式啟動器，請啟動整個 Compose 專案。Compose
需要 `DOCKER_GID`，也就是容器所見的 Docker socket 群組。`make docker-up` 會自動
查詢；自行執行 Compose 時，請先匯出此變數：

```bash
export DOCKER_GID="$(docker run --rm --pull never --network none \
  -v /var/run/docker.sock:/var/run/docker.sock:ro pcap-hunter:latest \
  python -c 'import os, sys; print(os.stat(sys.argv[1]).st_gid)' /var/run/docker.sock)"
docker compose up -d   # 工作台、工作服務、整合 API 與代理程式啟動器
make docker-down       # 停止所有服務
```

Docker Desktop 上的值為 `0`。在 Linux 的 Docker Engine 上也可以使用
`stat -c '%g' /var/run/docker.sock`。

### 用內附的擷取檔試跑

儲存庫附有一個小型合成擷取檔
[`tests/fixtures/e2e_small.pcap`](../../tests/fixtures/e2e_small.pcap)，內含 DNS、
一次 HTTP 下載、短暫的 TCP 工作階段與週期性 UDP 流量，沒有 TLS 交握。它是您
本機程式碼中的檔案，不是映像檔內的路徑。

1. 開啟 **Analyze → Upload & configure**，選擇該檔案。
2. 保留預設的 **Offline** 網路政策，並關閉 **Generate AI threat report**。
3. 點選 **Analyze capture**。**Analyze → Run queue** 會顯示每個階段；重新載入頁面不會中斷工作。
4. 完成後點選 **Review findings**，再查看 **Dashboard**、**Visualizations**、**Investigate → Evidence** 與 **Cases**。

這個檔案的 TLS 與情資豐富化區塊本來就會是空的，不代表其他擷取檔的結果也乾淨。

### 共用主機與跳板主機

工作台預設不需登入，並綁定在 `127.0.0.1:8501`。在共用主機上，可為
`pcap-hunter-ui` 啟用選用的啟動 token：取消 `docker-compose.yml` 中
`PCAP_HUNTER_UI_AUTH: token` 的註解（或將 `PCAP_HUNTER_UI_TOKEN` 設為自選的機密），
再**重建**容器：重新執行 `make docker-up`，或在已匯出 `DOCKER_GID` 的情況下執行
`docker compose up -d pcap-hunter-ui`。`docker compose restart` 會保留舊的環境變數。

啟動記錄會印出 `http://localhost:8501/?token=...` 啟動網址（使用
`PCAP_HUNTER_UI_TOKEN` 時請開啟 `/?token=<自選機密>`）。請透過本機連接埠轉送開啟。
token 會換成 `HttpOnly`、`SameSite=Strict` 的 Cookie 並從網址列移除，之後
`/api/ui/*` 都需要這個 Cookie。交換 Cookie **不會**消耗 token，只要機密仍有效，
啟動網址都能重複使用，請妥善保管。使用 `PCAP_HUNTER_UI_AUTH=token` 時，每次重新
啟動或重建 `pcap-hunter-ui` 都會產生新的 token；使用 `PCAP_HUNTER_UI_TOKEN` 時，
token 會維持不變，直到您修改變數並重建容器。兩種模式下，工作階段 Cookie 的機密
都會在每次 UI 重新啟動時更換。

工作階段 Cookie 會在同一主機名稱的不同連接埠之間共用。請只在工作台的主機名稱上
執行受信任的服務，或為工作台保留專用的主機名稱。

---

## 視覺導覽

左側選單依調查順序排列。含有多個檢視的區塊會展開成子頁面清單。目前所在的區塊
保持展開，點選其他區塊旁的箭頭可展開其清單，而不會離開目前頁面。點選區塊名稱會
回到您上次在該區塊使用的子頁面。每個子頁面都有自己的網址（例如
`/investigate/traffic`），因此重新整理、按**上一頁**或分享複製的連結，都會回到同一個
檢視。`/dashboard#sankey-flow`、`/analyze?view=runs` 等舊連結會轉址到對應頁面。螢幕
寬度在 820 px 以下時，選單會變成一列圖示，各區塊則在頁面頂端以可橫向捲動的連結列
顯示子頁面。

| 區塊 | 子頁面 |
| --- | --- |
| **Analyze** | Upload & configure · Run queue |
| **Dashboard** | 單一頁面 |
| **Visualizations** | Sankey flow · Network graph · Process connections · Packet sizes · Inter-arrival times · Traffic heatmap · Attack timeline |
| **Findings** | 單一頁面 |
| **Investigate** | Evidence · Traffic · MITRE ATT&CK · Threat intel · Raw data |
| **Reports** | Full report · AI threat report · Exports |
| **Cases** | 單一頁面 |
| **Settings** | LLM & reports · Threat intelligence · Analysis pipeline · Tools & YARA · Map & location · API access · Agent access · Data & retention · Runtime logs |

### Analyze — 上傳與執行佇列

**Upload & configure** 可接受單一擷取檔或批次檔案。將 `.pcap` 或 `.pcapng` 檔案
拖曳到頁面上，或加入伺服器在允許的擷取目錄中可讀取的路徑。多個檔案會成為同一個
批次案件，並進行跨檔案關聯。**Run setup** 會摘要已儲存的設定檔、網路對外連線
政策、啟用與略過的階段，以及 OSINT 上限。**Generate AI threat report** 只控制該次
提交是否執行選用的報告階段。

**Run queue** 會列出執行中、已完成、失敗與已取消的工作，以及各自的階段與進度。
工作儲存在 SQLite 並在背景執行，關閉瀏覽器不會停止工作。

- 上傳的檔案會以串流方式直接寫入磁碟，並檢查 PCAP/PCAPNG 的 Magic Bytes。預設
  上限為每檔 2 GiB（`PCAP_HUNTER_API_MAX_PCAP_BYTES`）、每批 50 個檔案與 5 GiB；
  瀏覽器會向伺服器讀取這些上限。
- 若驗證或排入佇列失敗，該批次已寫入的檔案與暫時案件都會被移除。

![Analyze 的 Upload & configure 子頁面：一個已遮蔽、準備上傳的擷取檔，Run setup 設為 Offline 政策、Balanced 設定檔且不產生 AI 報告](../images/workbench-v3/01-analyze-upload.png)

![Analyze 的 Run queue 子頁面：一次已完成、進度 100% 的單一擷取檔分析，已完成階段已打勾，略過的階段則顯示為略過並註明原因](../images/workbench-v3/02-analyze-run-queue.png)

### Dashboard — 地理概覽

Dashboard 一開始是世界流量地圖。目的地依洲、國家與城市分組，可展開的區域清單
保留每一個底層端點。地圖下方依序是擷取指標（封包數、解析的位元組數、流量數、
不重複 IP 端點與時間範圍）、風險與偵測器狀態、**Traffic at a glance**（解析位元組
的協定占比、目的地國家，以及流量最大主機的傳送／接收比例），以及 Top 10 表格。

選擇協定或國家可篩選地圖；選擇主機或 Top 10 列會在 Investigate 中開啟。若擷取檔
有記錄行程資訊，選擇地圖上的目的地會顯示其流量所見的擷取主機行程。擷取檔大小、
解析的流量位元組數與重播樣本大小是不同的量測值，會分別標示。

![Dashboard：擷取摘要與篩選列位於世界地圖上方，地圖依洲別歸納九個公開目的地，右側為所選目的地與依區域分組的目的地樹狀清單](../images/workbench-v3/03-dashboard.png)

### Visualizations — 視覺化

原本放在 Dashboard 底部的每一張圖表，現在都有自己的頁面，並使用完整的內容寬度。
除了 Process connections 有自己的控制項之外，每個頁面都有 **Export current chart**
（匯出 JSON 資料，不是封包匯出）。Dashboard 上的地圖、協定與國家選擇不會篩選這些
頁面。

- **Sankey flow** 追蹤從用戶端、服務到伺服器的流量。
- **Network graph** 以節點呈現每台主機，節點大小代表連線數，本機主機以紅色標示。
- **Process connections** 比較同一批次中兩台端點的 PCAPNG 擷取檔，分別以
  **First capture**（第一份擷取檔）與 **Second capture**（第二份擷取檔）選取。它會把
  兩台機器上交換了相同封包的行程連起來，並計算相符的通訊端組合與封包數。節點可拖曳，
  也可依機器、行程、IP、連接埠與 PID 逐層展開。**Drill-down order**（展開順序）可移動
  Machine 以下的任一層級或將其隱藏，地圖一次最多顯示 600 個節點。地圖上方有
  **Expand all**、**Collapse all**、**Fit view** 與 **Reset layout**。選取節點或連線後，
  地圖下方的通訊端組合清單只會列出其背後的配對；選取的配對會顯示一個相符封包，以及每台
  機器記錄的 PID。版面配置會在瀏覽器分頁的工作階段內保留，每種擷取檔順序各有獨立的
  版面配置。每個擷取檔上限為 64 MiB 與 100,000 個封包。隱私檢視會隱藏此頁面的行程身分。
- **Packet sizes** 與 **Inter-arrival times** 是每個封包位元組數與封包間隔秒數的分布。
- **Traffic heatmap** 顯示取樣封包的活動分布，時間以取樣封包涵蓋的範圍計算：每列標示該列的時間範圍；滑鼠移到各格上會顯示該格的時間範圍。若取樣封包涵蓋的範圍短於整份擷取檔，圖表下方會加上說明。未保存時間範圍的舊版分析，若保存的取樣足以重建時間範圍就會重建，無法重建時才顯示中性的區間標籤。
- **Attack timeline** 依嚴重程度將分析觀察結果繪製在配合擷取時長縮放的時間軸上，單位為秒、分鐘、小時或天。時間軸為空，不代表什麼事都沒發生。

![Visualizations 的 Sankey flow 子頁面：已遮蔽的用戶端節點經由 DNS 與 TCP 服務流向已遮蔽的目的地](../images/workbench-v3/04-visualizations-sankey-flow.png)

![Visualizations 的 Network graph 子頁面：12 台已遮蔽的主機以節點呈現，節點大小代表連線數，本機主機為紅色](../images/workbench-v3/05-visualizations-network-graph.png)

![Visualizations 的 Process connections 子頁面：First capture 為 docs-server.pcapng、Second capture 為 docs-workstation.pcapng，共 5 個通訊端組合與 65 個不重複的相符封包；另有 Drill-down order 標籤，以及 Expand all、Collapse all、Fit view 與 Reset layout，兩台機器都展開到各自的行程，並以五條行程連線相連](../images/workbench-v3/18-visualizations-process-connections.png)

*此畫面以一般檢視模式擷取自合成的 `docs-workstation.pcapng` 與 `docs-server.pcapng` 擷取檔組，因為隱私檢視會隱藏行程身分。兩台機器預設都會展開到行程層級。*

![Visualizations 的 Process connections 子頁面：工作站的 browser 行程依序展開到 192.0.2.10、TCP 52000 與 PID 4388，並選取該連接埠，因此 Map selection 列顯示 1 個通訊端組合，清單顯示 api-server ↔ browser，其 TCP 連線證據列出 api-server PID 812 與 browser PID 4388](../images/workbench-v3/19-visualizations-process-connections-drill-down.png)

*此畫面以一般檢視模式擷取自合成的 `docs-workstation.pcapng` 與 `docs-server.pcapng` 擷取檔組，因為隱私檢視會隱藏行程身分。地圖已平移到工作站這一側，因此伺服器的行程位於左側邊緣之外。*

![Visualizations 的 Traffic heatmap 子頁面：取樣封包活動方格圖，每列標示該列在取樣封包涵蓋範圍內的時間範圍](../images/workbench-v3/06-visualizations-traffic-heatmap.png)

![Visualizations 的 Attack timeline 子頁面：依對應發現判定的一筆中嚴重程度觀察結果，繪製在配合擷取時長縮放的時間軸上](../images/workbench-v3/07-visualizations-attack-timeline.png)

### Findings — 結論與後續行動

Findings 會說明目前的結論，並持續顯示管線涵蓋範圍與因政策而略過的階段。結論只
計算一次有效的偵測器發現。將發現標記為良性會降低其等級，原始發現仍會保留，並附上
您記錄的理由與範圍。若擷取檔唯一的風險證據是 OSINT 供應商的判定，結論會顯示 LOW，
並引導您到 **Investigate → Threat intel**。

嚴重程度與偵測器分類可篩選發現卡片。**By process** 可篩選出單一擷取主機行程的
相關發現；**Related by process** 會連結兩個來自不同偵測器類別、但涉及同一個行程的
發現。每個發現都能開啟 **Packet lineage**：可複製的顯示篩選器，以及佐證 PCAP 下載
（請見[安全模型](#隔離的解析器與匯出)）。

![Findings 頁面：中度風險結論、因網路政策而略過的階段、嚴重程度與偵測器分類，以及一張 DNS tunneling 發現卡片](../images/workbench-v3/08-findings.png)

![Findings 頁面的 By process 區塊：四個工作站行程執行個體及其啟動時間與發現數量，已選取 sync-agent PID 4120 並顯示其兩筆發現，beacon 發現的 Related by process 連結已展開，連到同一個行程的另一筆發現 Outbound traffic asymmetry](../images/workbench-v3/20-findings-by-process.png)

*此畫面以一般檢視模式擷取自合成的 `docs-workstation.pcapng` 與 `docs-server.pcapng` 擷取檔組，因為隱私檢視會隱藏行程身分。*

### Investigate — 證據、流量與情資

**Saved analysis** 可選擇要檢視哪一次已完成的分析，預設為最新一次。

- **Evidence** 以精確值與類型搜尋完整的已儲存清冊，包括 IP、網域、URL、JA3 指紋與
  檔案雜湊。每頁 100 筆並顯示總數。選擇一筆記錄會開啟細節面板，包含位置、流量、
  威脅情資判定、提及它的偵測結果、相關流量，以及重播、WHOIS/RDAP、封包溯源與複製等
  動作。
- **Traffic** 先顯示整份擷取的流量概覽（協定流量數、主要通訊端與時間序列流量）。
  保留的封包樣本可依 IP、協定與時間範圍篩選並逐步重播。內部、外部與特殊位址分道
  只表示方向，不代表地理位置。**Additional traffic views** 連結會開啟對應的
  Visualizations 頁面。
- **MITRE ATT&CK** 將網路觀察結果呈現為技術假設，而非端點執行的證明，並提供信心度、
  處置狀態、**Coverage & gaps** 與 Navigator 匯出。
- **Threat intel** 會把 VirusTotal、AbuseIPDB、GreyNoise、OTX 與 Shodan 的涵蓋狀態和
  「供應商查無資料」清楚區分，並保留判定、ASN、組織、分數與 WHOIS/RDAP 查詢。
- **Raw data** 包含已儲存的流量清冊、Zeek 記錄樣本、JA3/JA3S 記錄，以及提取檔與
  YARA 的中繼資料。選擇一筆流量會開啟細節面板；若擷取檔有記錄行程，可使用
  **Processes on capture host → View frames**。

![Investigate 的 Evidence 子頁面：位址已遮蔽的 IP 清冊，旁邊是在隱私檢視中隱藏內容的細節面板](../images/workbench-v3/09-investigate-evidence.png)

*在隱私檢視中，選取記錄後的細節面板只會顯示提示訊息；關閉隱私檢視時，面板才會顯示上述的細節內容。*

![Investigate 的 Traffic 子頁面：停在起點的通訊重播，包含控制列、選取的 DNS 交換，以及內部、外部與特殊位址分道](../images/workbench-v3/10-investigate-traffic.png)

*Traffic 頁面下方的通訊重播，停在起點。開啟「減少動態效果」時，播放會保持暫停。*

![Investigate 的 MITRE ATT&CK 子頁面：兩項技術假設（DNS 命令與控制、資料外洩），信心度 70%，尚未審查](../images/workbench-v3/11-investigate-mitre-attack.png)

![Investigate 的 Threat intel 子頁面：五個供應商都顯示 Not configured，已遮蔽的 IP 只列為 Observed only](../images/workbench-v3/12-investigate-threat-intel.png)

*在 Offline 政策下且未儲存任何 OSINT 金鑰時，每個供應商都顯示 Not configured，每個位址都只列為 Observed only，沒有豐富化資料。*

![Investigate 的 Raw data 子頁面：端點已遮蔽的已儲存流量清冊，旁邊是在隱私檢視中隱藏內容的細節面板](../images/workbench-v3/13-investigate-raw-data.png)

*在隱私檢視中，選取流量後的細節面板只會顯示提示訊息。*

![Investigate 的 Raw data 子頁面：範圍限定為 browser PID 4388 的流量，選取流量的佐證封包分為 Only selected process 與 Shared candidates 兩組，流量細節面板在 Processes on capture host 下列出兩個 browser 執行個體](../images/workbench-v3/21-investigate-raw-data-processes.png)

*此畫面以一般檢視模式擷取自合成的 `docs-workstation.pcapng` 與 `docs-server.pcapng` 擷取檔組，因為隱私檢視會隱藏行程身分。只有為單一行程開啟的 Raw data 才會顯示佐證封包。此畫面的開啟方式為：在 **Findings → By process** 選取 browser PID 4388，點選 **View destinations on map**，再於端點 `192.0.2.20` 點選 **Open 4 matching flows**。*

![封包 2（共用封包）的 Packet lineage 對話框：記錄到的兩個 browser 候選行程，已選取 PID 4388，另一個為 PID 4391，下方是 tshark 顯示篩選器、Copy tshark 與 Download supporting PCAP](../images/workbench-v3/22-investigate-packet-lineage-processes.png)

*此畫面以一般檢視模式擷取自合成的 `docs-workstation.pcapng` 與 `docs-server.pcapng` 擷取檔組，因為隱私檢視會隱藏行程身分。點選佐證封包的編號即可開啟這個對話框。*

### Reports — 報告與匯出

- **Full report** 在工作台內以網頁呈現與 PDF 相同的內容，旁邊即有 **Download PDF**。
  **Open in new tab** 會開啟可列印的頁面，**Re-render** 則依已儲存的資料重新產生。
  此頁面不執行任何指令碼，也不發出網路請求。因為內容含有擷取檔位址與案件細節，
  隱私檢視會隱藏此頁面。
- **AI threat report** 顯示已儲存的敘事報告，以及證據涵蓋範圍、引用來源與對外連線
  收據。**Refresh** 只會重新載入已儲存的狀態，不會啟動新的 LLM 工作。
- **Exports** 可下載 PDF 報告、Markdown 格式的敘事報告、JSON 格式的已儲存證據與
  流量，以及 CSV 格式的證據清冊。

Full report 與 **Download PDF** 使用工作台中選取的分析：預設為最新一筆，也可以是您在
**Investigate → Saved analysis** 選取或從 **Cases** 開啟的分析。整合 API 的
`GET /api/v1/cases/{case_id}/report.pdf` 預設使用該案件最新的一筆分析，請求以
`analysis_id` 指定時則使用該分析。

![Reports 的 Full report 子頁面：以工作台頁面呈現合成工作站擷取檔的報告，標題區塊上方有 Re-render、Open in new tab 與 Download PDF，下方是目錄的開頭](../images/workbench-v3/23-reports-full-report.png)

*此畫面以一般檢視模式擷取自合成的 `docs-workstation.pcapng` 與 `docs-server.pcapng` 擷取檔組，因為隱私檢視會隱藏 Full report。*

<!-- ![Reports 的 AI threat report 子頁面](../images/workbench-v3/14-reports-ai-report.png) -->
<!-- SCREENSHOT: 依下方「重新產生文件截圖」步驟擷取 14-reports-ai-report.png（需有含 AI 威脅報告的分析） -->

![Reports 的 Exports 子頁面：PDF 報告、Markdown 報告、JSON 證據與 CSV IOC 清冊的下載卡片；在隱私檢視中，PDF 與 Markdown 卡片會說明內容已隱藏並停用下載，JSON 與 CSV 則維持可用](../images/workbench-v3/15-reports-exports.png)

*在隱私檢視中，PDF 卡片會說明 PDF 已隱藏，Markdown 卡片會說明文字報告已隱藏並停用下載；JSON 證據與 CSV IOC 下載則維持可用。*

### Cases — 調查案件

每次 Analyze 提交都會自動建立案件。案件會跨工作階段保存擷取檔、分析、IOC、嚴重
程度、狀態、標籤與筆記。開啟案件可查看 **Analyses**、**Notes** 與 **IOCs** 分頁，
也能在 Investigate 中開啟已儲存的分析。

![Cases 頁面：開啟在 Analyses 分頁的案件，標題已遮蔽，並顯示狀態、嚴重程度與一筆已儲存的分析](../images/workbench-v3/16-cases.png)

*開啟中的案件，停在 Analyses 分頁。開啟案件時，這個檢視會取代案件清單。*

### Settings — 設定

Settings 位於選單底部，旁邊是系統健康狀態摘要。每個子頁面編輯同一份已儲存設定
的一部分；在子頁面之間切換時，單一的儲存列會保留尚未儲存的變更。已儲存的機密在
瀏覽器中只能寫入，並以加密方式保存。

- **LLM & reports**：供應商、驗證方式、模型、報告語言與上下文預算。
- **Threat intelligence**：OSINT 金鑰、要豐富化的公開 IP 數量、快取與即時供應商檢查。
- **Analysis pipeline**：封包深度預設組合與要執行的階段。
- **Tools & YARA**：偵測到的 Zeek 與 TShark，以及 YARA 規則目錄。
- **Map & location**：地圖使用的自家位置。
- **API access**：整合 API 狀態（唯讀；金鑰透過 API 管理）。
- **Agent access**：建立與撤銷限定案件範圍的代理程式憑證。
- **Data & retention**：保留中的資料筆數與保留狀態。瀏覽器不會刪除任何資料。
- **Runtime logs**：工作佇列最近 50 筆項目，唯讀。

![Settings 的 LLM & reports 子頁面：已選取 LM Studio、base URL 已遮蔽、API 金鑰欄位空白，以及儲存列；選單中列出 Settings 的九個子頁面](../images/workbench-v3/17-settings-llm.png)

---

## 分析內容

### 分析管線

| # | 階段 | 主要產出 |
| --- | --- | --- |
| 1 | 封包計數 | 以 Capinfos 計算封包總數，必要時改用 TShark |
| 2 | 封包解析 | 以 TShark 欄位取得流量、端點、協定與時間（預設 200,000 個封包） |
| 3 | Zeek | `conn`、`dns`、`http`、`ssl` 記錄，以及存在時的 `files`、`notice`、`weird` 與 `x509` |
| 4 | DNS 分析 | DGA、通道、Fast Flux、NXDOMAIN 與查詢頻率 |
| 5 | TLS 憑證 | 憑證鏈驗證，以及自簽、過期與未來日期的憑證 |
| 6 | 信標偵測 | 流量層與連線層的週期性排名 |
| 7 | HTTP 酬載提取 | 提取的內容與其 SHA-256 雜湊 |
| 8 | YARA | 提取檔的規則比對 |
| 9 | OSINT | 在政策與金鑰允許時，查詢合格指標的供應商信譽 |
| 10 | LLM 報告 | 由已清理證據產生的選用敘事報告 |

封包解析與 Zeek 平行執行；之後 DNS、TLS、信標偵測與酬載提取可同時執行。TLS 優先
使用 Zeek 的憑證證據；需要深入擷取且同時執行酬載提取時，兩者共用一次 TShark 讀取。
每個外部工具呼叫都有逾時上限，每個工作也有 30 分鐘的時間上限
（`JOB_DEADLINE_SECONDS`），到期後會保留並標示有效的部分結果。

**Analysis pipeline** 的預設組合決定解析深度：**Fast triage**（50,000 個封包）、
**Balanced**（200,000 個）與 **Deep inspection**（不限封包數）。

### 偵測器與評分

- **關聯與風險評分**以 `1 − Π(1 − wᵢsᵢ)` 合併訊號，讓弱訊號以遞減方式疊加。已確認的
  第一層 OSINT 偵測會設定最低分數。關聯結果與攻擊時間軸會隨每次分析保存。
- **IOC 嚴重程度**取最高的佐證發現。私有、回送及其他非全域位址不會因佐證發現而
  升到 medium 以上，因此受害主機不會被列為高嚴重程度指標。
- **DNS**：以熵值與可發音程度評估 DGA、偵測通道、以新出現位址計算 Fast Flux，以及
  查詢頻率。沒有時間戳記的 Zeek `dns.log` 列會保留，只有以時間為基礎的量測（Fast
  Flux 變化率、查詢頻率與首見／末見時間）不使用它們。
- **TLS**：憑證驗證，以及 JA3/JA3S 指紋比對；內建目錄收錄 23 個已知惡意程式與工具
  的指紋（例如 Cobalt Strike、Trickbot、Emotet 與 QakBot）。
- **信標偵測**：間隔規律性、抖動與傳輸量一致性，並對基礎設施 DNS 解析器、天生具
  週期性的協定與常見服務連接埠加以懲罰。僅憑時間規律不足以證明是命令與控制。
- **流量**：具方向性的資料外洩候選（位元組比 10:1 且至少 1 MB），以及 C2 可疑連接埠；
  對應 ATT&CK 時需持續使用該連接埠。
- **Zeek**：`notice.log` 警示、`http.log` 異常（IP 字面值 `Host`、罕見 User-Agent、
  週期性 POST URI、明文 Basic 驗證），以及 `files.log` 的 MD5／SHA-1／SHA-256 雜湊，
  會與提取檔雜湊一起匯出為 IOC。
- **偵測器登錄**：發現會連同偵測器與設定檔雜湊一起版本化。每個偵測器各有額度，
  避免單一類型的大量發現擠掉其他發現。

### 擷取主機的行程資訊

使用 Wireshark 5 的 `dumpcap` 擷取時，會記錄每個封包由本機哪個行程傳送或接收。請在
端點上以 `dumpcap -D` 列出介面，再以
`dumpcap -i <n> --process-info=basic -w endpoint.pcapng` 擷取。PCAP Hunter 也能讀取
舊版 macOS Darwin 的行程註記。它會保存行程名稱、PID 與可取得的啟動時間，不保存命令列、
路徑與使用者名稱。一般 PCAP 檔或在其他主機擷取的檔案通常沒有這類證據。

分析主機需要 TShark 5.0 以上版本，才能讀取原生行程記錄。Docker 映像檔內建
TShark 5.0.0；若主機安裝的 TShark 版本較舊，將不會顯示原生行程記錄。

每個保留的封包都會列出其上記錄的候選行程：

- **Only selected process**（唯一）：擷取檔將所選行程記錄為唯一的候選行程。
- **Shared candidates**（共用）：擷取檔在同一個封包上也記錄了其他行程。
- **Exclusivity unknown**（不確定）：已儲存的證據無法顯示是否有其他行程存在。

沒有保留註記的封包不會顯示候選行程。行程資訊會出現在地圖目的地細節、Raw data 流量、
**Findings → By process** 與 **Visualizations → Process connections**；後者比較的
擷取檔每份上限為 64 MiB 與 100,000 個封包。分享用的佐證封包下載會移除 PCAPNG 行程中繼
資料。導覽的 [Visualizations](#visualizations--視覺化)、
[Findings](#findings--結論與後續行動) 與 [Investigate](#investigate--證據流量與情資)
有相關畫面。使用手冊說明了如何[查看擷取主機的行程名稱](workbench-manual.md#查看擷取主機的行程名稱)
與[比對兩台端點的行程](workbench-manual.md#比對兩台端點的行程)。

### OSINT 情資豐富化

VirusTotal、AbuseIPDB、GreyNoise、OTX 與 Shodan 會平行查詢，並具備有限次數重試、
`Retry-After` 處理與各供應商的斷路器。結果快取在 SQLite；預設查詢前 50 個公開 IP 與
100 個網域；反向 DNS 有查詢上限並快取 7 天。供應商狀態會區分正常、快取、速率受限、
金鑰遭拒與無資料。

### LLM 報告

在 **Settings → LLM & reports** 選擇 **LM Studio**（本機）、**OpenAI** 或 **Anthropic**。
本機 LM Studio 會逐節產生報告以配合較小的上下文視窗；雲端供應商則一次送出完整上下文。
Anthropic 模型包含 `claude-opus-4-8`（預設）、`claude-sonnet-4-6` 與 `claude-haiku-4-5`。
OpenAI 與 Anthropic 可使用 API 金鑰；Anthropic 也能透過 Claude Code 使用 Claude 訂閱
（請見 [LLM 訂閱模式](#llm-訂閱模式)）。

報告會引用已儲存的證據，包含風險矩陣與 IOC 摘要表，並可使用 9 種語言撰寫：美式
英文、繁體中文（zh-tw）、簡體中文（zh-cn）、日文、韓文、義大利文、西班牙文、法文與
德文。繁體中文報告使用台灣用語，章節標題與已儲存的引用摘要也都以繁體中文撰寫。舊版
儲存的設定值 `Tradition Chinese (zh-tw)` 會視為繁體中文。其他非英文語言的部分章節
標題可能仍是英文，PDF 本身的標籤則一律為英文。
上下文預算可選 10K 到 1M token，並採 50% 輸入上限；明確啟用時也可不設上限。

### 匯出格式

- **CSV / JSON**，具 CSV 注入防護。
- 整合 API 提供的 **STIX 2.1** IOC 摘要。修正過的指標會取得較晚的 `modified` 時間，
  `created` 維持不變，讓匯入端保留修正後的版本。
- **ATT&CK Navigator** 圖層與技術證據 JSON。
- **PDF**，包含執行摘要、偵測器發現、風險矩陣、IOC 表格與 SVG 圖表，由 WeasyPrint
  離線產生，並標示 `TLP:CLEAR`。

---

## 安全模型

PCAP Hunter 將每個擷取檔都視為惡意輸入。預設狀態是：不對外連線、解析器內沒有網路、
您操作的服務都沒有 Docker socket，且不把模型用不到的資料送給模型。

### 網路對外連線政策

新的分析預設為 **Offline**。可在 **Settings** 設定，或在
**Analyze → Upload & configure** 為單次執行選擇。工作服務會採用執行政策與已儲存政策
中較嚴格的一個。

| 政策 | 反向 DNS | OSINT | 雲端 AI 與訂閱 CLI | 本機 LLM |
| --- | --- | --- | --- | --- |
| **Offline**（預設） | 略過 | 略過 | 封鎖 | 允許 |
| **Intel only** | 允許（有上限） | 允許 | 封鎖 | 允許 |
| **Full** | 允許（有上限） | 允許 | 允許 | 允許 |

每次儲存的分析都會記錄實際生效的政策與對外請求次數。互動式 WHOIS/RDAP 查詢、供應商
測試、模型清單與訂閱檢查會依序使用已儲存政策、`PCAP_HUNTER_EGRESS_POLICY`，最後是
**Offline**。**Intel only** 允許 WHOIS/RDAP、供應商測試與本機模型探測；雲端模型清單與
訂閱檢查需要 **Full**。

OSINT 請求不會跟隨重新導向，因此重新導向無法把 API 金鑰帶到其他來源。回應內容上限
為 8 MiB，WHOIS 轉介必須解析為公開位址。

### 隔離的解析器與匯出

- **擷取分析。** 每個工作台或 API 擷取檔都在獨立的暫用 Docker 容器中解析：停用網路、
  根檔案系統唯讀，並只取得擷取檔的唯讀快照。TShark 以 `-n` 執行，Zeek 使用
  `ZEEK_DNS_FAKE=1`，解析子行程的環境變數與資源都受到限制。容器無法啟動時，工作會
  失敗，絕不改用主機解析。情資豐富化與報告合成之後才在受信任的工作服務中執行，並
  遵守政策。
- **佐證擷取檔匯出。** **Packet lineage** 下載（工作台或整合 API）同樣交給工作服務。
  一個停用網路的容器會篩選唯讀快照、移除 PCAPNG 行程中繼資料、重新計算封包數，並
  產生內含 `supporting.pcapng` 與 `manifest.json` 的 `supporting.zip`。匯出上限為
  10,000 個封包與 32 MiB。ZIP 只能由發出請求的連線在完成後 60 秒內取回一次。交付前
  會再次檢查目前的案件、擷取檔身分，以及（API 請求時）原本的 full 權限憑證。中斷
  連線會取消匯出。工作服務在分析工作程序之外，另外保留一個專供匯出使用的工作程序。
  同一時間最多可有四個尚未完成的匯出，每個 API 金鑰或工作台各兩個。達到上限，或匯出
  工作程序未在 10 秒內接手時，下載會回傳 `503 supporting_export_busy`，請稍後再試。
  [佐證 PCAP 匯出（英文）](../API.md#supporting-pcap-export)
- **代理程式擷取檔**使用獨立的離線啟動器，不執行情資豐富化或報告合成。
- **誰持有 Docker socket。** 只有 `pcap-hunter-jobs` 與 `pcap-hunter-agent-worker` 掛載它；
  UI、API 與解析容器都沒有。這兩個服務即使以唯讀方式掛載 socket，仍具有 Docker 管理
  權限，而且解析容器與主機共用核心。

已儲存的收據 `capture_metrics.egress.capture_execution` 會記錄 `container` 或
`in-process`，隔離工作也會記錄快照的 SHA-256 與大小。主機開發可選擇行程內解析（請見
[執行工作服務](#執行工作服務)），此時收據會將 `capture_metrics.egress.isolation` 記為
`none`，並顯示在 Reports 的 **Network egress**。

### 送往模型的內容

報告提示由已清理的證據組成。URL 會保留協定、主機、路徑與簡短易讀的參數名稱；認證
資訊、查詢值、片段與類似 token 的參數名稱都會被移除。供應商錯誤只記錄錯誤類型、
狀態碼與請求 ID。轉譯後的報告會解除連結的作用，並以 `[image omitted]` 取代圖片，因此
開啟報告不會觸發對外請求。過長或異常的敘事會改以自動換行的純文字顯示。

### 訂閱 CLI 鎖定

訂閱模式只會在 `claude --help` 確認支援所有鎖定選項後，才執行已登入的 Claude Code
CLI。每次執行都使用 `-p` 搭配 `--tools ""`、`--restricted`、`--safe-mode`、
`--strict-mcp-config`、`--setting-sources ""`、`--disable-slash-commands` 與
`--no-session-persistence`，並停用 claude.ai 帳號連接器
（`ENABLE_CLAUDEAI_MCP_SERVERS=false`）。執行會在空的暫存目錄中進行，環境變數採允許
清單，因此 `ANTHROPIC_API_KEY`、`OPENAI_API_KEY` 等 API 金鑰變數不會傳入，且只接受
單回合結果。Codex 會直接拒絕：目前沒有經過驗證、可停用所有工具的 Codex 設定，因此在
收到證據前就會拒絕執行。詳見 [LLM 訂閱模式](#llm-訂閱模式)。

### 隱私檢視

在任何工作台網址加上 `?privacy=1`。頁面會把 IP 位址、主機名稱、URL、電子郵件、MAC
位址、擷取檔名、路徑、雜湊、案件 ID、案件標題與筆記、組織、城市、國家與自家位置替換
成 `[IP 01]` 等編號標籤，地圖座標則歸零：世界地圖會把每個目的地放在其所屬洲別的固定點，
並省略自家位置標記。同一個值在該工作階段的每個頁面都使用同一個標籤。部分檢視會直接隱藏：
Full report 與 PDF、AI threat report 的文字報告與主張內容、Markdown 報告下載、行程身分、
報告引用細節，以及代理程式憑證的建立。由模型或分析人員撰寫的文字會整段隱藏，而非
依樣式比對遮蔽，因此 **Export dashboard** 會以 `[NARRATIVE REDACTED]` 取代這些內容。
分析人員或規則作者隨分析保存的文字也一樣：ATT&CK 假設的分析人員註記會變成
`[NOTE REDACTED]`，YARA 比對結果的規則中繼資料（說明、作者及任何自訂欄位）會變成
`[RULE METADATA REDACTED]`，規則名稱、標籤與比對數量則保留。
已保存的偵測證據會依其在保存結構中的位置決定顯示方式：結構未列出的欄位一律隱藏；
ATT&CK 處置狀態若不是 `unreviewed`、`confirmed` 或 `dismissed`，會變成
`[DISPOSITION REDACTED]`；本機路徑、規則檔名或自由輸入的鍵名則整個換成一個標籤。
分段保存的大型紀錄也適用相同規則。隱私檢視不會更動任何數字、總數，或清單與計數表的
項目數：分析流程自行寫入的名稱（警示與嚴重程度名稱）會原樣保留，兩個不同的名稱不會
共用同一個標籤。分析在專屬欄位中保存的案件 ID 或檔案雜湊（MD5、SHA-1 或 SHA-256），
出現在其他任何地方時都會換成同一個標籤：規則名稱或標籤、發現項目的標題、通知訊息、
指標的說明文字或 DNS 名稱皆然，不分大小寫，也不論前後緊接的是底線、字母或其他字元，
但有幾項已知限制：雜湊只比對完整的十六進位字面值（Base64 編碼、以空白分隔或部分
截斷的雜湊仍會保持可見），而少於四個字元的短 ID 只在前後沒有緊接字母或數字時才會
取代（因此夾在英數字詞彙內的短 ID 會保持可見）。只有 ID 或雜湊本身會被取代，其餘
文字保留；計數名稱若含有 ID 或雜湊，則整個換成一個標籤。這些識別碼只取自應用程式
自己的 ID 與雜湊欄位，不會從自由文字或規則中繼資料取得。
隱私檢視是供截圖與設計交付使用的顯示模式，不會修改已儲存的資料；在此模式下編輯設定也
不會把替代標籤存成設定值。

### 機密與瀏覽器

已儲存的供應商金鑰以 `pcap-hunter-config-keys` volume 中的隨機金鑰加密，在瀏覽器中
只能寫入。將供應商的基礎網址改到其他主機時，該金鑰會被清除。工作台會送出嚴格的
安全標頭，包括禁止嵌入框架與載入遠端資源的 CSP。請讓工作台與 API 只綁定本機回送位址。

---

## 升級注意事項

完整內容請見 [CHANGELOG.md](../../CHANGELOG.md)（英文）。升級前請注意：

1. **先備份。** 暫停提交，讓佇列中與執行中的代理程式工作完成，停止所有會寫入的
   服務，再將資料掛載目錄（預設 `./data`）與 `pcap-hunter-home`、
   `pcap-hunter-config-keys` 兩個 volume 一起備份。完整順序請見
   [備份與還原](#備份與還原)。
2. **資料庫遷移會自動進行，且無法回復。** 新服務啟動時會直接升級案件資料庫。此版本
   會升到結構版本 9，在先前結構變更（包括暫存隔離匯出結果的資料表）之上，新增記錄
   每次嘗試各階段結果的 `jobs.stage_outcomes` 欄位。只認得較舊結構版本（包含結構
   版本 8）的程式會拒絕開啟較新的資料庫（`UnsupportedSchemaVersion`），因此僅退回
   舊映像檔時需要還原升級前的備份。
3. **同一時間只執行一個版本的中介服務。** 先停止舊的 `pcap-hunter-jobs` 與
   `pcap-hunter-api`，再啟動新的服務；`docker compose up -d` 重建容器時就會這麼做。
   UI、API 與工作服務共用案件資料庫與工作協定，請從同一次建置部署。
4. **使用新的 `docker-compose.yml`。** 工作服務現在會以唯讀方式掛載代理程式輸入
   volume，讓匯出能讀取已儲存的代理程式擷取檔。Compose 也需要 `DOCKER_GID`，且不會
   改用 root 群組。
5. **規劃容量時多算一個解析容器。** 佐證擷取檔匯出現在由保留的匯出工作程序在獨立、
   停用網路的容器中執行，因此工作服務可同時執行的容器數，會比分析工作程序數多一個
   （請見[執行工作服務](#執行工作服務)）。
6. **部分結論會改變。** 唯一風險證據是 OSINT 供應商判定的擷取檔，現在會顯示 LOW；
   已儲存的供應商判定仍可在 **Investigate → Threat intel** 查看。
7. **舊書籤仍可使用。** Dashboard 圖表錨點，以及舊的 Analyze、Investigate、Reports 與
   Settings 網址，都會轉址到新的子頁面。

---

## 安裝

### 方案 A — Docker（建議）

Docker 是標準的建置與驗證方式。請使用[快速開始](#快速開始)的指令，或依
[預先建置映像檔安裝指南](install-prebuilt-image.md)，從 GHCR 拉取附有 SLSA 來源證明與
CycloneDX SBOM 認證、已簽署的 `linux/amd64` + `linux/arm64` 發佈映像檔。

```bash
make docker-up        # 建置並啟動工作台 → http://localhost:8501
make docker-verify    # 在映像檔內執行格式檢查、lint 與完整測試
make docker-down      # 停止 Compose 服務
```

Compose 注意事項：

- **資料目錄。** `./data` 會掛載到 `/app/data`，因此擷取檔、提取檔、已儲存的 Zeek
  預覽與案件資料庫都存放在主機上。YARA 規則請放在 `./data/yara_rules`。可設定
  `PCAP_HUNTER_DATA_BIND` 改用其他主機目錄。
- **Linux 擁有者權限。** 容器以 `uid 1000`（`gid 1000`）執行。在 Linux 上，啟動
  Compose 前資料目錄必須已存在且 `uid 1000` 可寫入，例如
  `mkdir -p ./data && sudo chown -R 1000:1000 ./data`。
- **Docker socket 群組（`DOCKER_GID`）。** 工作服務與代理程式啟動器會加入 socket 的
  群組。未設定 `DOCKER_GID` 時 Compose 會拒絕啟動。`make docker-up` 會自動查詢；
  `make docker-down` 不需要群組，也不需要映像檔。也可以寫在 `docker-compose.yml` 旁的
  `.env` 檔案中。
- **上傳。** 工作台（`POST /api/ui/uploads`）與 API（`POST /api/v1/pcaps`）會將上傳
  內容直接串流寫入 `./data/api_uploads`（Compose 容器內為 `/app/data/api_uploads`）。
  若要改用其他目錄，請見[自訂 Compose 上傳目錄](#自訂-compose-上傳目錄)。代理程式
  提交（`POST /api/v1/agent/captures`）會先由 Starlette 解析：較小的檔案留在記憶體，
  較大的檔案暫存到 `TMPDIR`（`/app/upload-tmp`，即 `pcap-hunter-upload-tmp` volume）。
  複製到上傳目錄時，上限為 `PCAP_HUNTER_API_MAX_PCAP_BYTES` 與 100 MiB 中較小者，但
  暫存檔可能更大。
- **暫存區。** 工作服務會為每個執行中的分析，在磁碟型的
  `pcap-hunter-job-input-staging` volume 暫存一份擷取檔快照，並透過 tmpfs 的
  `pcap-hunter-job-staging` volume 傳遞有容量上限的結果。兩者都是暫時性資料。Docker
  Engine 須支援 API 1.47 以上及預設 seccomp 設定。
- **已儲存資料。** Compose 設定 `PCAP_HUNTER_PRESERVE_SAVED_DATA=1`，只會阻止 API 的
  每小時清理讓已儲存案件過期。原始上傳檔與提取檔仍依各自的保留期限處理（請見
  [資料與保留期限](#資料與保留期限)）。
- **LM Studio** 在主機上執行時，可透過 `http://host.docker.internal:1234/v1`
  （`LM_BASE_URL`）連線。
- **訂閱模式**會連線到主機上的輔助程式 `http://host.docker.internal:28765`，請以
  `make subscription-bridge` 啟動。
- **整合 API。** `pcap-hunter-api` 使用同一個映像檔，在 8000 連接埠提供服務。

#### 自訂 Compose 上傳目錄

請使用 Compose 覆寫檔，為 UI 與 API 設定相同的容器絕對路徑。只匯出變數或寫入 `.env`
時，原本的服務仍會使用預設目錄。將以下內容儲存為 `docker-compose.yml` 旁的
`compose.uploads.yml`：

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

之後執行 Compose 指令時請一併指定這兩個檔案。若路徑位於 `/app/data` 之外，請在
`pcap-hunter-ui`、`pcap-hunter-api` 與 `pcap-hunter-jobs` 以相同的容器路徑掛載同一個
目錄，授予 `uid 1000` 寫入權限，並納入備份。

### 方案 B — 主機安裝（開發與舊版介面）

> 這不是執行工作台的支援方式，請使用 Docker 或預先建置的映像檔。主機開發時，
> `make run-web` 會提供相同的 React 工作台，除本節安裝外還需要 Node.js/npm。

`scripts/install.py` 會偵測作業系統與套件管理器、安裝系統工具與 Python 套件，最後
檢查所有項目：

```bash
git clone https://github.com/ninedter/pcap-hunter.git
cd pcap-hunter
python3 scripts/install.py
make run-web          # React 工作台於 127.0.0.1:8501，在行程內解析
```

| 平台 | 套件管理器 | 系統套件 |
| --- | --- | --- |
| macOS | `brew` | `wireshark`（tshark + capinfos）、`zeek`、`yara`，以及 PDF 匯出所需的 `pango` + `glib` + `cairo` |
| Linux | `apt-get` | `tshark`、`zeek`、`yara`、`libpcap0.8` 與 WeasyPrint 函式庫（`libpango-1.0-0`、`libpangocairo-1.0-0`、`libpangoft2-1.0-0`、`libharfbuzz0b`、`libcairo2`、`libgdk-pixbuf-2.0-0`、`shared-mime-info`、`fonts-dejavu-core`）；其他發行版會提供 dnf/pacman 提示 |
| Windows | `winget` → `choco` → `scoop` | Wireshark 與 YARA。Zeek 沒有原生 Windows 版本，請改用 Docker 或 WSL2 |

安裝程式會以 pip 安裝 `requirements.txt`（包含執行階段、開發與舊版介面的套件）。
若系統工具已安裝、只需要執行階段套件，請使用
`python3 -m pip install -r requirements-runtime.txt`。支援的 Python 版本是 3.13，映像檔、
CI 與含雜湊的鎖定檔都以它為目標。`weasyprint`、`yara-python` 與 `streamlit` 為選用
套件，缺少時應用程式會降級運作。

| 平台 | 指令 |
| --- | --- |
| macOS / Linux | `make install` |
| Windows（PowerShell） | `.\scripts\install.ps1` |
| 任何平台 | `python3 scripts/install.py` |

```text
python3 scripts/install.py              # 完整安裝 + 驗證
python3 scripts/install.py --check-only # 只檢查相依套件
python3 scripts/install.py --skip-system # 只安裝 Python 套件
python3 scripts/install.py --skip-python # 只安裝系統工具
python3 scripts/install.py --dry-run    # 列出指令但不執行
python3 scripts/install.py --yes        # 非互動模式
```

可用 `make doctor`（macOS/Linux）或 `python3 scripts/install.py --check-only` 檢查安裝。
在 Windows 上，請在 Docker（`make docker-up`，或在 Docker Desktop 設定 `DOCKER_GID=0`
後執行 `docker compose up --build`）或 WSL2 Ubuntu 中執行完整管線。

**舊版 Streamlit 介面。** `make run` 會在沒有 Docker socket 的主機上啟動舊版 Streamlit
介面。它是執行階段映像檔以外的選用套件組：`pip install -e '.[legacy]'`。使用手冊請見
[USER_MANUAL.md](USER_MANUAL.md)。

**離線 CLI。** 執行 `pip install -e .` 後，`pcap-hunter analyze capture.pcap` 可在不啟動
伺服器的情況下分析擷取檔，並將 JSON 輸出至標準輸出（`--packet-limit`、`--no-zeek`、
`--no-carve`、`--case-id`）。此指令需要在沒有 Docker socket 的主機上執行，且不會儲存
案件。`pcap-hunter web`、`pcap-hunter api` 與 `pcap-hunter agent-supervisor` 會啟動各項服務。

---

## 服務維運

### 執行工作服務

Compose 為工作台與 API 執行同一個 `pcap-hunter-jobs` 服務
（`PCAP_HUNTER_JOBS_MODE=external`）。獨立執行的伺服器預設內嵌工作服務。若在主機上
分開執行工作台與 API，請將兩者都設為 `PCAP_HUNTER_JOBS_MODE=external`，再從同一份程式碼
執行一次 `PCAP_HUNTER_JOBS_MODE=external make run-jobs`。三者必須共用案件資料庫、擷取檔
路徑與對外連線設定。執行階段的憑證與訂閱輔助程式存取請設定在工作服務上。

工作程序預設為 `PCAP_HUNTER_CAPTURE_EXECUTION=container`。獨立的 Docker 工作程序需要
`PCAP_HUNTER_JOB_IMAGE`（受信任的本機執行階段映像檔）與 `PCAP_HUNTER_JOB_STAGING`
（Docker daemon 可讀取的既有私人目錄）。`PCAP_HUNTER_JOB_INPUT_STAGING` 可另外指定輸入
目錄。

每個分析工作程序一次執行一個解析容器，另有一個工作程序保留給佐證擷取檔匯出。規劃
Docker 主機容量時，請以工作程序數再加一個容器計算。工作程序數為
`PCAP_HUNTER_API_WORKERS`；未設定時，預設為工作服務可用 CPU 數的一半，且不超過其記憶體
上限每 1.5 GiB 一個。

`make run-web`、`make run-jobs`、`make run-api` 與 `make run-api-dev` 會為主機開發設定
`PCAP_HUNTER_CAPTURE_EXECUTION=in-process`。只有在 macOS 或 Windows 原生執行的 Python
可在有 Docker socket 的情況下使用此模式。在 Linux（包括容器內）上，只要設定了或偵測到
Docker socket，工作程序就會在啟動時及每次執行解析指令前封鎖行程內解析。行程內模式會在
啟動時及每個擷取工作記錄警告，匯出也會在本機執行。

到達工作時間上限時，工作程序會停止解析器，並可從已完成的檢查點復原有效的部分證據。
遺留的容器與暫存目錄會依部署與嘗試次數清理。若外部工作服務停止，已提交的工作會留在
SQLite，顯示為 **Waiting for jobs service**，直到有工作程序接手。

### 資料與保留期限

**Settings → Data & retention** 只顯示筆數，瀏覽器不會刪除任何資料。若要刪除案件，請以
具備 `full` 權限的金鑰呼叫整合 API 的 `DELETE /api/v1/cases/{case_id}`。若有工作正在
執行，刪除會回傳 `409`。

整合 API 每小時執行一次清理，且**只**在 `pcap-hunter-api` 中執行。沒有 API 的部署不會
每小時清理舊的上傳檔、快取 PDF 或已完成的工作。

| 類別 | 變數 | 預設值 |
| --- | --- | --- |
| 已儲存案件 | `PCAP_HUNTER_CASE_TTL_DAYS` | `0`（永久） |
| 上傳的擷取檔 | `PCAP_HUNTER_CAPTURE_TTL_DAYS`（備援：`PCAP_HUNTER_API_PCAP_TTL_DAYS`） | 7 天 |
| 提取檔 | `PCAP_HUNTER_CARVED_TTL_DAYS`（備援：`PCAP_HUNTER_API_ARTIFACT_TTL_DAYS`） | 30 天 |
| 快取 PDF、已完成工作 | `PCAP_HUNTER_API_ARTIFACT_TTL_DAYS`、`PCAP_HUNTER_API_JOB_TTL_DAYS` | 30 天 |
| 主機 Zeek 執行目錄 | 固定 | 7 天 |

設為 `0` 表示永久保留。執行酬載提取時也會清除逾期的提取目錄，因此請在
`pcap-hunter-api` 與 `pcap-hunter-jobs` 設定相同的 `PCAP_HUNTER_CARVED_TTL_DAYS`。隔離
工作結束時會丟棄完整的 Zeek 記錄；有限的樣本、JA3/JA3S 記錄、關聯結果、時間軸與 IOC
會保存在 SQLite。

### 備份與還原

1. 暫停提交。
2. 讓 `pcap-hunter-api` 與 `pcap-hunter-agent-worker` 繼續執行，直到所有佇列中及執行中的
   代理程式工作都進入 `done`、`failed` 或 `cancelled`。可使用具 `jobs:read` 權限的代理
   程式金鑰呼叫 `GET /api/v1/agent/jobs/{job_id}` 確認。
3. 停止 UI、API、代理程式啟動器及其他會寫入的程序，並讓 `pcap-hunter-jobs` 完成工作後
   停止（其停止寬限時間為 35 分鐘）。
4. 將資料掛載目錄與 `pcap-hunter-home`、`pcap-hunter-config-keys` 兩個 volume 一起備份。
   啟動任何服務前，請先把三者全部還原。

案件資料庫會保存最多四個佐證擷取檔 ZIP（每個最大 33 MiB），直到被取回或過期。即使
下載已過期，資料庫或其 WAL 檔案的備份仍可能保留這些封包內容，請比照擷取檔保護備份。

---

## 設定

- 預設值：`app/config.py`。已儲存設定：`~/.pcap_hunter_config.json`，由 `ConfigManager` 管理。
- 已儲存的金鑰以隨機金鑰檔加密。可設定 `PCAP_HUNTER_CONFIG_KEY_FILE` 將金鑰檔移出設定
  目錄，並將兩者一起備份。
- OSINT 金鑰的環境變數覆寫：`OTX_KEY`、`VT_KEY`、`ABUSEIPDB_KEY`、`GREYNOISE_KEY`、`SHODAN_KEY`。
- LLM 預設值：LM Studio，位於 `http://localhost:1234/v1`。
- YARA：目錄留空時，若 `data/yara_rules/` 存在則自動使用。
- 設定 API 會以 HTTP 422 拒絕 `cfg_zeek_bin` 與 `cfg_tshark_bin`；解析器由執行環境自行尋找。

### LLM 訂閱模式

產生 Anthropic 報告時，可以使用自己的 Claude 訂閱。請在主機上安裝 Claude Code 並登入。
在 **Settings → LLM & reports** 選擇 **Anthropic**，將 **Authentication** 設為
**Subscription**，可選填模型別名（`opus`、`sonnet` 或 `fable`；留空則使用 CLI 預設值），
再點選 **Check subscription**。訂閱報告需要 **Full** 對外連線政策。

在確認 Codex 有可停用所有工具的設定之前，無法使用 Codex 訂閱產生報告。在 codex-cli
0.174.0 上，即使停用清單中的所有功能，`unified_exec` 仍會啟用。已登入的 ChatGPT 帳號仍會
出現在狀態檢查中，並回傳 `ready: false`。

PCAP Hunter 不會讀取或儲存訂閱憑證；CLI 使用自己的登入狀態，已匯出的
`CLAUDE_CODE_OAUTH_TOKEN` 會原封不動地傳給 CLI。以 API 金鑰或 Console／雲端供應商登入的
CLI 會被拒絕，因此訂閱模式絕不會向 API 帳戶計費。在無頭主機上，請執行
`claude setup-token`，並在啟動輔助程式的 shell 中匯出它輸出的 `CLAUDE_CODE_OAUTH_TOKEN`。

- **Docker：** 在主機上執行 `make subscription-bridge`。輔助程式監聽 `127.0.0.1:28765`，
  容器透過 `http://host.docker.internal:28765` 連線。
- **主機安裝：** 不需要輔助程式，CLI 直接在本機執行。
- **Linux 的 Docker：** 將輔助程式綁定到 Docker 橋接網路，`host.docker.internal` 才連得到：
  `make subscription-bridge ARGS="--host 172.17.0.1"`。仍需要 Bearer token。
- **資料目錄已搬移：** 使用 `PCAP_HUNTER_DATA_BIND` 時，請以
  `make subscription-bridge ARGS="--token-file <資料目錄>/.subscription-bridge-token"` 啟動。

輔助程式需要存放在 `data/.subscription-bridge-token` 的 Bearer token（自動建立，權限
`0600`），並拒絕任何帶有 `Origin` 標頭的請求，因此網頁無法呼叫它。更新應用程式時，請一併
更新並重新啟動輔助程式。

環境變數：`PCAP_HUNTER_SUBSCRIPTION_BRIDGE_URL`（Compose 預設為
`http://host.docker.internal:28765`；留空則在本機執行 CLI）、
`PCAP_HUNTER_SUBSCRIPTION_BRIDGE_TOKEN`／`PCAP_HUNTER_SUBSCRIPTION_BRIDGE_TOKEN_FILE`，以及
`PCAP_HUNTER_CLAUDE_BIN`／`PCAP_HUNTER_CODEX_BIN`。

使用前請留意各供應商的條款：

- Anthropic 不允許第三方應用程式提供 Claude.ai 登入，但不禁止您以自己的訂閱登入未經
  修改的 Claude Code（[法律與合規](https://code.claude.com/docs/en/legal-and-compliance)）。
- OpenAI 建議自動化作業使用 API 金鑰（[Codex 驗證](https://developers.openai.com/codex/auth)）。
- 本專案不支援 Gemini：其 CLI 條款禁止第三方使用其登入
  （[條款](https://github.com/google-gemini/gemini-cli/blob/main/docs/resources/tos-privacy.md)）。

### 主要門檻值

偵測器門檻值來自 `default` 偵測設定檔 `config/detection-profiles/default.yaml`。
`app/config.py` 在 `INFORMATIONAL_ONLY_CONSTANTS` 中列出的偵測常數不會被任何程式碼
讀取，修改它們不會改變任何結果。

| 設定項 | 預設值 | 用途 |
| --- | --- | --- |
| DGA | 分數 ≥ 0.5 列為發現；高於 0.3 列為候選 | 每個標籤依常見字母組合、母音比例、連續子音、數字、十六進位樣式與長度評分；10 個字元以上的標籤，熵值超過最大值的 0.9 時另外加分。少於 6 個字元的標籤不評分 |
| Fast Flux | 分數 ≥ 0.5 列為發現；高於 0.2 列為候選 | 相異 IP 超過 10 個加 0.30（超過 5 個加 0.20；超過 3 個加 0.10）；TTL 低於 60 秒、每分鐘位址變動超過 2 次各加 0.25。僅憑 IP 數量無法達到 0.5 |
| 流量不對稱 | 外送 ≥ 1 MB；分數 ≥ 0.4 時標記 | 資料外洩候選。比例達 5:1、10:1 或 100:1 分別得 0.15、0.30 或 0.50；外送超過 10 MB 或 100 MB 再加 0.15 或 0.30 |
| C2 常見連接埠 | 4444、5555、6666、7777、8888、9999、1337、31337 | 連接埠異常清單 |
| TShark 欄位解析 | 200,000 個封包 | 預設解析上限（`0` 為不限） |
| Zeek 分析列數 | 每份記錄 200,000 列 | `dns`、`ssl`、`x509`、`http`、`notice` 與 `files`；`conn` 也讀取到相同上限，用來將流量對應到 Zeek 連線 |
| 流量取樣 | 每條流量 5,000 筆 | 真實總計維持精確 |
| 工作時間上限 | 1,800 秒 | 保留部分結果 |
| 子行程逾時 | Zeek 600 秒；解析 900 秒；計數 120 秒；酬載提取與 TLS 300 秒 | 外部工具呼叫皆有上限 |

---

## 整合 API

8000 連接埠上的 FastAPI 服務讓 SOAR、SIEM 與指令碼能提交擷取檔、輪詢工作、取得案件與
PDF 報告，以及拉取 IOC 摘要（JSON、CSV 與 STIX 2.1）。它與工作台共用分析管線、工作服務、
案件資料庫與設定。整合金鑰（`phk_`）透過需驗證的管理端點管理，例如
`POST /api/v1/admin/keys`；初始金鑰來自 `PCAP_HUNTER_API_KEY` 與 `PCAP_HUNTER_FEED_KEY`。
上傳內容會以串流方式寫入並在排入佇列前驗證，提交失敗時會移除其檔案與暫時建立的案件。代理程式
上傳與 JSON 內容會在讀取前先完成驗證。

```bash
make run-api     # 主機開發，127.0.0.1:8000，在行程內解析
make smoke-api   # 對本機 API 執行端對端冒煙測試
curl http://localhost:8000/healthz
```

在 Compose 中，請先匯出 `DOCKER_GID`，再與專案其他服務一起啟動（請見[快速開始](#快速開始)）。

參考文件：**[docs/API.md](../API.md)**（由 OpenAPI 產生，英文）與
**[整合 API 說明（繁體中文）](api/README.md)**（SIEM 與 SOAR 指南）。

---

## 代理程式存取

**Settings → Agent access** 可建立限定案件與操作、具到期時間的 `pha_` 憑證（預設 7 天）。
代理程式可分頁查詢已儲存的證據與流量、引用不可變的快照、將擷取檔提交到隔離的離線工作
程序，並新增供分析師審閱的調查草稿。代理程式憑證無法管理金鑰、變更設定、刪除案件或選擇
模型端點。

本機 stdio MCP 轉接器（`python -m app.agents.mcp`，使用官方 MCP Python SDK 2.3.0）在 API
容器內執行，並使用相同的已驗證 API；沒有遠端 MCP 端點。詳見
[代理程式操作說明](AGENT_USAGE.md)（[English](../AGENT_USAGE.md)）與
[實作與發佈計畫（英文）](../AGENTIC_RELEASE_PLAN.md)。

---

## 系統架構

```text
app/
├── agents/       # 案件範圍代理程式路由、stdio MCP 轉接器、受信任啟動器、佇列暫存
├── analysis/     # 關聯、流量分析、敘事、擷取可視性
├── api/          # 整合 API：路由、金鑰驗證、速率限制、IOC 摘要、自動清理
├── contracts/    # 版本化的保存格式與 Pydantic UI 合約
├── database/     # SQLite 連線、user_version 遷移、各專用儲存層
├── detectors/    # 偵測器登錄與分析設定檔
├── llm/          # LLM 用戶端、供應商分派、訂閱 CLI 與輔助程式
├── pipeline/     # 10 階段管線；runner.py 為無介面進入點
├── reports/      # PDF 與 HTML 報告產生、SVG 圖表
├── security/     # 對外連線政策、解析器防護、資料清理、強化的 HTTP
├── services/     # 工作服務與工作程序、擷取與匯出隔離、設定、路徑、封包溯源
├── threat_intel/ # MITRE ATT&CK 對應
├── web/          # 工作台 FastAPI 應用程式、啟動 token、建置後的 React 檔案
├── ui/           # 選用的舊版 Streamlit 介面
├── utils/        # 匯出輔助、GeoIP、設定、資料保留、STIX
├── cli.py        # pcap-hunter 指令
└── main.py       # 選用的舊版 Streamlit 進入點

web/              # React 19 + Vite 工作台、單元測試與 Playwright/axe 冒煙測試
docker/           # 執行階段驗證程式與原生元件清單
scripts/          # 安裝程式、相依性檢查、冒煙測試、文件與效能測試工具
tests/            # Python 測試、API 測試、驗收指令碼與測試資料
```

Compose 以同一個映像檔執行四個服務：`pcap-hunter-ui`（8501）、`pcap-hunter-api`（8000）、
`pcap-hunter-jobs` 與 `pcap-hunter-agent-worker`。

---

## 開發

執行 Python 測試時一律加上 `PYTHONPATH=.`。

```bash
make verify          # Ruff 格式檢查、Ruff + 指定範圍的 mypy、完整 pytest（覆蓋率下限 66%）
make test            # pytest 與覆蓋率
make test-pdf        # PDF 與圖表測試
make lint            # ruff check . 與 mypy app/pipeline app/api
make format          # ruff format .
make docker-verify   # 在映像檔內執行相同檢查（涉及建置的變更）
```

前端，於 `web/` 目錄：

```bash
npm ci
npm run dev           # Vite 開發伺服器
npm run build:web     # 正式版前端（映像檔所使用的版本）
npm run test:ui       # node --test
npm run test:unit     # Vitest + Testing Library
npm run typecheck:ui  # 產生的 OpenAPI 型別 + TypeScript checkJs
npm run test:e2e      # 對 FastAPI 提供的建置版本執行 Playwright + axe
```

`make web-build` 會建置前端並複製到 `app/web/static/`；`make run-web` 再於
`127.0.0.1:8501` 提供服務。

請使用與正式環境相同形狀的測試資料：真實的 dataclass、DataFrame 與原樣的工具輸出，而非
簡化的 dict。範例請見 `tests/test_pdf_integration.py`。新增 PDF 章節或圖表時，請一併擴充
對應的整合測試與圖表測試。

### CI

必要的 `test` 檢查整合 `quick`（鎖定檔、工作流程、Ruff、mypy、文件連結、產生的 API 文件，
以及前端建置、單元測試與合約型別）與 `python-fast`（OpenAPI 與合約差異，以及快速 Python
測試）。原生 amd64 與 arm64 工作會建置映像檔、執行完整測試與隔離驗收，並以 Trivy 掃描；
HIGH 與 CRITICAL 結果會讓工作失敗。語料庫、效能測試與 Playwright/axe 工作則個別回報結果。

### 容器安全維護

執行階段使用公開 Wolfi 套件庫的已簽署套件；Debian 只用於隔離的 Node 建置階段。TShark
5.0.0 與 Zeek 9.0.1 LTS 從以校驗碼固定的原始碼編譯，清單記錄在
[`docker/native-components.json`](../../docker/native-components.json)。每次建置時，
`docker/verify_runtime.py` 都會檢查原生元件版本與 XML 函式庫的連結。CI 會保留掃描結果、
SBOM 與元件清單。Wolfi 是滾動更新的發行版，每次發佈前都要重新建置並重新掃描。掃描通過只
代表涵蓋已知的公告。

### Make 目標

| 目標 | 功能 |
| --- | --- |
| `make install` / `install-system` / `install-python` | 完整安裝、僅系統工具、僅 Python 套件 |
| `make doctor` / `make check-deps` | 檢查相依套件 |
| `make run-web` | 建置前端並於 `127.0.0.1:8501` 提供工作台（行程內解析） |
| `make run-api` / `make run-api-dev` | 整合 API 於 `127.0.0.1:8000`（dev 加上 `--reload`） |
| `make run-jobs` | 外部工作模式所用的共用工作服務 |
| `make run` | 舊版 Streamlit 介面 |
| `make web-build` | `npm ci` + `npm run build:web`，複製到 `app/web/static/` |
| `make test` / `make test-pdf` / `make verify` | 測試、PDF 測試、提交前檢查 |
| `make lint` / `make format` | Ruff + 指定範圍的 mypy／Ruff 格式化 |
| `make docker-build` / `make docker-up` / `make docker-down` | 建置映像檔、啟動工作台、停止 Compose |
| `make docker-verify` | 在映像檔內執行完整檢查 |
| `make smoke-api` | API 冒煙測試 |
| `make subscription-bridge` | 讓 Docker 使用 Claude 訂閱產生報告的主機輔助程式 |
| `make lock` / `make lock-check` | 重新編譯 uv 鎖定檔／有差異即失敗 |
| `make fix-permissions` | 授予 macOS BPF 擷取權限 |
| `make clean` | 清除快取 |

### 相依套件鎖定檔

容器建置只從三個由 [`uv`](https://docs.astral.sh/uv/) 針對 Python 3.13 編譯、含雜湊的鎖定檔
安裝套件：

| 鎖定檔 | 編譯來源 | 使用者 |
| --- | --- | --- |
| `requirements.lock` | `requirements-runtime.txt` | 執行階段映像檔 |
| `requirements-test.lock` | 執行階段 + `requirements-dev.txt` + `requirements-legacy.txt` | 測試映像檔、CI |
| `requirements-build.lock` | `requirements-build.txt` | 建置工具、固定雜湊的 uv |

修改輸入的版本範圍後，`make lock` 會重新編譯，並在允許的情況下保留既有版本。若要更新單一
套件，請執行鎖定檔標頭中的指令並加上 `--upgrade-package <name>`。`make lock-check` 只在
`tmp/lock-check/` 中作業，有任何差異即失敗。修改鎖定檔後請以 `make docker-verify` 驗證。

### 重新產生文件截圖

導覽圖片 01–17 取自 Docker 中執行的工作台（使用隱私檢視），分析的是合成擷取檔
[`tests/fixtures/docs_tour.pcap`](../../tests/fixtures/docs_tour.pcap)
（由 [`tests/fixtures/_make_docs_tour.py`](../../tests/fixtures/_make_docs_tour.py)
產生）。由於 `docs_tour.pcap` 使用真實的公開 DNS 解析器位址，讓世界地圖有目的地可繪製，
因此只能在預設的 **Offline** 對外連線政策下分析。獨立的資料目錄與 Compose 專案可
避免本機案件、已儲存設定、金鑰與快取出現在畫面中。文件用的服務同樣使用 8501 連接埠，
請先停止正在執行的服務。

```bash
DOCS_DATA="$(mktemp -d)"
cp tests/fixtures/docs_tour.pcap "$DOCS_DATA/docs_tour.pcap"
# 僅限 Linux：授予容器 uid 1000 存取此私人目錄的權限。
#   sudo chown -R 1000:1000 "$DOCS_DATA"
export COMPOSE_PROJECT_NAME=pcap-hunter-docs   # 全新的設定與金鑰 volume
PCAP_HUNTER_DATA_BIND="$DOCS_DATA" make docker-up
# 請在預設的 Offline 對外連線政策下分析 docs_tour.pcap，再將瀏覽器的網頁顯示區域設為
# 1440 × 1000 像素，開啟每個導覽頁面並加上 ?privacy=1 後截圖。
DOCKER_GID=unused docker compose -p pcap-hunter-docs down -v   # 只移除文件專案的 volume
```

Compose 的 volume 沒有固定名稱，因此這個專案會使用自己的 `pcap-hunter-docs_*`
volume，工作服務的暫存 volume 也會依 `COMPOSE_PROJECT_NAME` 命名。截圖前請以
`docker volume ls` 確認。執行 `down -v` 時務必加上 `-p pcap-hunter-docs`：若在未設定
`COMPOSE_PROJECT_NAME` 的 shell 中省略它，會刪除平常部署所用的 volume。

隱私檢視會隱藏 Full report 與行程身分，因此圖片 18–23 改以一般檢視模式，取自第二組
完全合成的擷取檔：
[`tests/fixtures/docs-workstation.pcapng`](../../tests/fixtures/docs-workstation.pcapng)
與 [`tests/fixtures/docs-server.pcapng`](../../tests/fixtures/docs-server.pcapng)，由
[`tests/fixtures/_make_docs_process_pair.py`](../../tests/fixtures/_make_docs_process_pair.py)
產生。其位址都是 RFC 5737 文件用位址，行程名稱則是虛構的。
`tests/test_docs_process_fixture.py` 會檢查產生器能重現已提交的檔案。關閉第一個文件用
服務後，以上述指令啟動第二個，同樣使用 8501 連接埠與
`COMPOSE_PROJECT_NAME=pcap-hunter-docs`，並只將這組擷取檔複製到新的 `DOCS_DATA` 目錄。
關閉方式也相同：`DOCKER_GID=unused docker compose -p pcap-hunter-docs down -v`。在
**Offline** 政策下、不勾選 **Generate AI threat report**，以同一批次上傳兩個檔案。這樣
會建立一個含有兩筆分析的案件。工作台會開啟最後完成的分析，因此擷取圖片 20、21 與 23
之前，若 **Investigate → Saved analysis** 尚未選取 `docs-workstation.pcapng`，請先選取
它。這個選擇會以 `?analysis_id=…` 保留在頁面網址中；開啟新分頁時請保留此參數。接著將
瀏覽器的網頁顯示區域設為 1440 × 1000 像素，網址不加 `?privacy=1`，再擷取下列畫面：

- 18 與 19：**Visualizations → Process connections**，分別為預設檢視，以及將一個
  工作站行程展開到 PID 並選取一個連接埠。
- 20：**Findings**，並選取一個 **By process** 執行個體。
- 21：`browser · PID 4388` 的 **Investigate → Raw data**。在 **Findings** 選取該
  **By process** 執行個體並點選 **View destinations on map**。在
  **Other flow endpoints** 下選擇 `192.0.2.20`，點選 **Open 4 matching flows**，再選取
  `192.0.2.10 → 192.0.2.20` 這筆流量。只有為單一行程開啟的 Raw data 才會顯示佐證封包。
- 22：該頁面上某個佐證封包的 **Packet lineage** 對話框。
- 23：**Reports → Full report**。

行程地圖會把版面配置保存在瀏覽器的工作階段儲存空間中，因此每張圖片都請從新分頁開始。
隱私檢視會整段隱藏文字報告與主張內容，其他值則依樣式比對結果遮蔽，單一標籤的主機名稱與
其他自由文字仍可能漏網，而圖片 18–23 完全沒有遮蔽。這些圖片沒有自動檢查，提交前請逐一
讀過 `docs/images/workbench-v3/` 中每張圖片上所有可見的文字。
`scripts/capture_screenshots.py` 只用於舊版 Streamlit 使用手冊。

---

## 說明文件

- **[工作台使用手冊（繁體中文）](workbench-manual.md)** · **[Workbench manual (English)](../en/workbench-manual.md)**
- **[預先建置映像檔安裝指南](install-prebuilt-image.md)** · **[Install the prebuilt image (English)](../install-prebuilt-image.md)**
- **[整合 API 參考文件（英文）](../API.md)** — 路由、結構、驗證與設定
- **[整合 API 說明（繁體中文）](api/README.md)** — SIEM 與 SOAR 範例
- **[代理程式操作說明](AGENT_USAGE.md)** · **[Agent usage and MCP setup (English)](../AGENT_USAGE.md)**
- **[代理程式實作與發佈計畫（英文）](../AGENTIC_RELEASE_PLAN.md)**
- **[舊版使用手冊](USER_MANUAL.md)** · **[Legacy Streamlit manual (English)](../en/USER_MANUAL.md)**
- **[變更記錄（英文）](../../CHANGELOG.md)**
- **[English README](../../README.md)**

---

## 授權條款

[MIT License](../../LICENSE)。
