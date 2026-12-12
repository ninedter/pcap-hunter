# PCAP Hunter v3 工作台使用手冊

> [English](../en/workbench-manual.md) · [Streamlit 舊版手冊](USER_MANUAL.md)說明的是 `make run` 介面。

第 3 版工作台是透過 8501 連接埠提供的 React 介面，左側選單列出 **Analyze**、**Dashboard**、**Visualizations**、**Findings**、**Investigate**、**Reports**、**Cases** 與 **Settings**；各區段的頁面請見[介面導覽](#介面導覽)。即使完全離線、沒有 LLM 或 OSINT 金鑰，仍可執行封包分析並保存證據。請將每項偵測結果視為調查線索，並回查原始流量加以驗證。

## 啟動工作台

請在儲存庫根目錄使用 Docker，這是受支援的安裝方式。映像檔內含經測試的 Zeek、TShark、Python 與 PDF 相依套件。若要直接下載已發布的多架構預建映像檔而不在本機編譯，請參閱[安裝預先建置的映像檔](install-prebuilt-image.md)。

```bash
make docker-up
# 開啟 http://localhost:8501
```

Docker Compose 將工作台繫結在本機 8501 連接埠。`make docker-up` 會啟動工作台及工作服務。若也要在本機 8000 連接埠使用整合 API，請另行啟動 `pcap-hunter-api`。[API 啟動方式](../API.md#quick-start)

- **資料目錄：** 主機的 `./data` 會掛載到容器的 `/app/data`；若要使用其他資料目錄，請在啟動前設定 `PCAP_HUNTER_DATA_BIND`。在 Linux 主機上，請確認實際綁定掛載目錄對容器內的 `uid 1000` 具備寫入權限（若您的主機 UID 不是 1000，請以提權方式變更擁有者，例如 `mkdir -p ./data && sudo chown -R 1000:1000 ./data`，或授予 `uid 1000` 等效寫入權限）。
- **已保存設定與加密金鑰 volume：** 保存的設定存放於 `pcap-hunter-home`，其隨機 Fernet 加密金鑰則存放於獨立的 `pcap-hunter-config-keys` volume（`PCAP_HUNTER_CONFIG_KEY_FILE=/home/runner/.pcap-hunter-keys/config.key`）。從舊版升級後首次啟動時，程式會自動複製原本位於 home volume 的金鑰、驗證可解密既有憑證，然後移除舊副本。備份或還原前，請先暫停提交。請讓 API 中介服務（`pcap-hunter-api`）與代理程式啟動器（`pcap-hunter-agent-worker`）繼續執行，直到所有佇列中及執行中的代理工作都進入 `done`、`failed` 或 `cancelled` 狀態，以便 API 中介服務儲存成功的結果。接著停止 UI、API、代理程式啟動器及其他會寫入資料的行程，並讓 `pcap-hunter-jobs` 完成執行中的工作後停止。請一併保存兩個 volume，以及資料掛載目錄（預設為 `./data`）中的資料庫和擷取檔。重新啟動服務前請先還原完整備份，讓已儲存的憑證能以對應的金鑰解密。
- **資料庫結構升級：** 案件資料庫會自動升級至結構版本 9，在先前遷移（包括結構版本 8 新增的暫存隔離匯出結果資料表）之上，新增記錄每次嘗試各階段結果的 `jobs.stage_outcomes` 欄位。較舊版本的程式（包含結構版本 8）無法開啟 v9 資料庫（`UnsupportedSchemaVersion`），因此僅退回舊映像檔時需要還原升級前的備份。資料庫與預寫日誌（WAL）可能寫入最多四個暫存的佐證封包 ZIP，每個上限為 33 MiB。即使下載已到期，備份仍可能保留這些封包內容，請比照擷取檔保護備份。
- **Docker 存取權限：** Compose 需要 `DOCKER_GID`（Docker socket 的群組 ID）。`make docker-up` 會自動設定；直接執行 `docker compose` 前請自行設定。工作服務使用 socket 建立暫用的解析容器，並為每個執行中的擷取分析暫存一份快照。[工作服務設定](README.md#執行工作服務)
- **停止服務：** `make docker-down`。

### 選用的 UI 啟動權杖（共用主機與跳板主機）

本機 loopback 的工作台預設不需登入。若部署在共用主機或跳板主機上，可為 `pcap-hunter-ui` 啟用選用的 Jupyter 風格啟動權杖：

1. 在 `docker-compose.yml` 中取消 `PCAP_HUNTER_UI_AUTH: token` 的註解（或將 `PCAP_HUNTER_UI_TOKEN` 設為自選金鑰），再執行 `docker compose up -d pcap-hunter-ui` **重建**容器。請勿使用 `docker compose restart`，該指令會保留舊的容器環境變數。
2. 從 `pcap-hunter-ui` 容器的啟動記錄中取得 `http://localhost:8501/?token=...` 啟動網址（若使用 `PCAP_HUNTER_UI_TOKEN`，則開啟 `/?token=<自選金鑰>`）。
3. 透過本機連接埠轉送開啟該網址。伺服器會將權杖交換成 `HttpOnly`、`SameSite=Strict` 的瀏覽器 Cookie，並從網址列移除權杖；之後所有 `/api/ui/*` 請求都需要該 Cookie。
4. **重複使用與輪替：** 交換 Cookie 並**不會**消耗該權杖——只要該金鑰仍有效，啟動網址即可**重複使用**，因此請妥善保管。使用 `PCAP_HUNTER_UI_AUTH=token` 時，每次重新啟動或重建 `pcap-hunter-ui` 都會產生新的隨機啟動權杖；使用 `PCAP_HUNTER_UI_TOKEN` 時，啟動金鑰會維持不變，直到修改環境變數並執行 `docker compose up -d pcap-hunter-ui` 重建容器（不論何種方式，內部工作階段 Cookie 金鑰都會在每次 UI 重啟時輪替）。

啟用權杖模式後，瀏覽器會將工作階段 Cookie 傳送給同一主機名稱下不同連接埠的服務。請只在工作台的主機名稱上執行受信任的服務。若也需要執行不受信任的網頁服務，請為工作台保留專用的主機名稱。

若要在主機上開發，須先備妥 Python 3.13、應用程式相依套件、Node.js/npm 與原生分析工具，再執行 `make run-web`。這會建置並於 `127.0.0.1:8501` 提供相同的 React 工作台，並明確啟用工作行程內的擷取解析。`make run` 可在沒有 Docker socket 的主機啟動舊版 Streamlit 介面（屬於 `requirements-runtime.txt` 與執行階段映像檔之外的選用 `legacy` 套件組，需以 `pip install -e '.[legacy]'` 安裝）。安裝細節請參閱 [README 安裝說明](README.md#安裝)。

## 介面導覽

左側選單列出各個區段。**Dashboard**、**Findings** 與 **Cases** 各為單一頁面；其他區段分成多個頁面，每個頁面都有自己的網址，因此重新整理、上一頁／下一頁或複製的連結都會回到同一個畫面。本手冊以 **區段 → 頁面** 表示頁面，例如 **Investigate → Traffic**。

| 區段 | 頁面與網址 |
| --- | --- |
| **Analyze** | Upload & configure `/analyze/upload` · Run queue `/analyze/run-queue` |
| **Dashboard** | 單一頁面：`/dashboard` |
| **Visualizations** | Sankey flow `/visualizations/sankey-flow` · Network graph `/visualizations/network-graph` · Process connections `/visualizations/process-connections` · Packet sizes `/visualizations/packet-sizes` · Inter-arrival times `/visualizations/inter-arrival-times` · Traffic heatmap `/visualizations/traffic-heatmap` · Attack timeline `/visualizations/attack-timeline` |
| **Findings** | 單一頁面：`/findings` |
| **Investigate** | Evidence `/investigate/evidence` · Traffic `/investigate/traffic` · MITRE ATT&CK `/investigate/mitre-attack` · Threat intel `/investigate/threat-intel` · Raw data `/investigate/raw-data` |
| **Reports** | Full report `/reports/full-report` · AI threat report `/reports/ai-report` · Exports `/reports/exports` |
| **Cases** | 單一頁面：`/cases` |
| **Settings**（選單底部） | LLM & reports `/settings/llm` · Threat intelligence `/settings/threat-intelligence` · Analysis pipeline `/settings/analysis-pipeline` · Tools & YARA `/settings/tools-yara` · Map & location `/settings/map-location` · API access `/settings/api-access` · Agent access `/settings/agent-access` · Data & retention `/settings/data-retention` · Runtime logs `/settings/runtime-logs` |

- **選單：** 目前所在的區段會保持展開，並醒目標示目前的頁面。選取其他區段旁的箭頭，即可查看該區段的頁面，而不會離開目前的頁面。選取區段名稱會回到您在此瀏覽器分頁中最後使用的該區段頁面；若尚未使用過，則開啟第一個頁面。頁首的齒輪圖示也以相同方式開啟 Settings。開啟 Settings 時，選單會標示需要處理的頁面。
- **窄螢幕：** 畫面寬度在 820 px 以下時，選單會變成視窗頂端的一排圖示，目前區段的頁面則以可橫向捲動的連結列顯示在頁面上方。
- **保留的狀態：** 在同一區段的頁面之間切換時，會保留該區段的狀態，例如尚未儲存的 Settings 變更，或在 Investigate 選取的分析。頁面本身的內容會在您返回時重新載入。
- **仍為分頁的項目：** 案件的 **Analyses**、**Notes** 與 **IOCs**，以及 **Investigate → MITRE ATT&CK** 內的 **Findings**、**Coverage & gaps** 與 **Exports**，仍是頁面內的分頁。
- **舊連結：** 指向 Dashboard 圖表的連結（例如 `/dashboard#sankey-flow`）會開啟對應的 **Visualizations** 頁面；`/dashboard#world-flow-map` 與 `/dashboard#top-10-analysis` 仍會留在 Dashboard。`/analyze?view=runs` 會開啟 **Analyze → Run queue**；`/investigate`、`/reports`、`/settings` 或 `/visualizations` 會開啟該區段的第一個頁面。網址中的查詢字串（例如隱私檢視的 `?privacy=1`）在開啟任何頁面時都會保留。

## 使用內附擷取檔完成第一次分析

儲存庫內附一個完全由合成資料組成的小型樣本：[`tests/fixtures/e2e_small.pcap`](../../tests/fixtures/e2e_small.pcap)。其中有範例 DNS、HTTP、短暫 TCP 連線及週期性 UDP 流量，但沒有 TLS 握手。此檔案位於您下載的儲存庫中，**不在**執行時的 Docker 映像檔內。

1. 開啟 **Analyze → Upload & configure**，從電腦選取該檔案。瀏覽器的檔案選擇器可讀取本機儲存庫，即使容器內沒有該檔案也可以上傳。
2. 維持預設的 **Offline** 對外連線政策，並在第一次未設定模型時先關閉 **Generate AI threat report**。本機封包分析不需要 OSINT 金鑰；被政策略過的情資階段會清楚標示為政策或涵蓋範圍說明。
3. 選取 **Analyze capture**。工作台會切換到 **Analyze → Run queue**，顯示每個工作的階段、進度及失敗原因。重新整理頁面或稍後再回來，不會中止背景工作；完成的分析會另外存入案件。
4. 完成後選取 **Review findings**，再查看 **Dashboard**、**Visualizations** 各頁面、**Investigate → Evidence**、**Investigate → Traffic** 與 **Cases**。此合成樣本沒有 TLS 握手，也不一定有情資結果，因此相關區塊可能是空的；這不代表其他擷取檔沒有威脅。

![v3 工作台的上傳與執行設定畫面](../images/workbench-v3/01-analyze-upload.png)

## 加入擷取檔

將 `.pcap` 或 `.pcapng` 檔案拖曳到 **Analyze**，或使用檔案選擇器。

- **串流上傳與上限：** 工作台會向伺服器取得目前的容量上限——預設為**單檔 2 GiB**（`PCAP_HUNTER_API_MAX_PCAP_BYTES`）、**最多 50 個非空白檔案**、**每批總計 5 GiB**（`UPLOAD_MAX_BATCH_BYTES`）。超過上限的請求會先透過 `Content-Length` 提早拒絕，並在串流過程中再次檢查。工作台（`POST /api/ui/uploads`）與整合 API 上傳端點（`POST /api/v1/pcaps`）皆會將請求區塊**直接**串流寫入預設目錄 `./data/api_uploads`（Compose 容器內為 `/app/data/api_uploads`）。若以獨立伺服器執行，可在其環境中設定 `PCAP_HUNTER_API_UPLOADS_DIR`。使用 Compose 時，請在 UI 和 API 服務中設定相同的容器路徑，並透過共用掛載讓工作服務能從相同路徑讀取檔案。請參考[自訂 Compose 上傳目錄的範例](README.md#自訂-compose-上傳目錄)，並確認目的地有足夠的可用空間。代理程式擷取提交端點 `POST /api/v1/agent/captures` 則先由 Starlette 解析 multipart 請求。較小的檔案暫存在記憶體，較大的檔案寫到 `TMPDIR`（Compose 容器內為 `/app/upload-tmp`）。複製到上傳目錄時，檔案大小上限為 `PCAP_HUNTER_API_MAX_PCAP_BYTES` 與 **100 MiB** 中較小的值。先前的暫存檔可能超過此上限，請另外預留暫存空間。
- **格式驗證與失敗回滾：** 系統會檢查每個檔案的 `.pcap`／`.pcapng` magic bytes；若串流寫入、大小或數量驗證、magic bytes 檢查或排入佇列失敗，該批次已建立的檔案會一併刪除，暫時建立的案件也會移除。加入多個檔案時，系統會建立一個批次案件，並為每個檔案建立工作；如果部分工作失敗，只有已完成的工作會提供結果。
- **容器內路徑：** 也可以輸入**容器內路徑**並選取 **Add path**。在標準 Docker 設定中，請把擷取檔放在主機掛載的 `./data` 目錄下，然後使用其 `/app/data/...` 路徑；伺服器只接受允許的擷取目錄內、可讀取的 PCAP/PCAPNG 檔案。上傳檔案與容器路徑必須分批提交。未掛載到容器的主機路徑無法直接使用。

### 查看擷取主機的行程名稱

在 Windows、Linux 或 macOS 端點上執行 Wireshark 5 的 `dumpcap -D` 列出介面，將 `dumpcap -i 1 --process-info=basic -w endpoint.pcapng` 中的 1 換成所選的介面編號後開始擷取。上傳檔案並啟用封包解析，開啟 **Investigate → Raw data**，選取流量紀錄後，即可在 **Processes on capture host** 查看行程名稱與 PID。按下 **View frames** 可查看該行程對應的封包。分析主機需要 TShark 5.0 以上版本，才能讀取原生行程記錄。Docker 映像檔內建 TShark 5.0.0；若主機安裝的 TShark 版本較舊，將不會顯示原生行程記錄。

同一個封包可能對應多個行程。權限不足或連線時間過短，都可能使部分封包缺少行程資訊。舊版 macOS 的 Darwin 行程註記也受支援。一般 PCAP 無法還原未記錄的行程名稱。下載佐證封包時，系統會移除 PCAPNG 的行程中繼資料，保留原始上傳檔。

在 **Findings → Detector findings → By process** 選取擷取主機上的行程執行個體，即可篩選偵測結果。每個執行個體的筆數會依目前選取的狀態更新。點選結果中列出的封包編號，可在 **Packet lineage** 查看該執行個體的佐證。**Shared only** 表示該筆結果的所有相符封包都記錄了多個候選行程，所選行程只是其中之一。再次選取同一個執行個體即可清除行程篩選條件。

![Findings 頁面的 By process 區塊：列出四個擷取主機行程執行個體及各自的偵測結果數量，已選取 sync-agent · PID 4120 並顯示兩張偵測結果卡片，Periodic network traffic 下方的 Related by process 已展開，連結到 Outbound traffic asymmetry](../images/workbench-v3/20-findings-by-process.png)

*此畫面以一般檢視模式擷取自合成的 `docs-workstation.pcapng` 與 `docs-server.pcapng` 擷取檔組，因為隱私檢視會隱藏行程身分。*

在 **By process** 選取行程執行個體，再點選 **View destinations on map**。Dashboard 會顯示該執行個體在已儲存流量中出現的雙向端點。選取地圖上的目的地或 **Other flow endpoints** 中的位址，再點選 **Open matching flows**，即可在 **Investigate → Raw data** 查看該執行個體與端點的相符流量。同一筆流量可能記錄多個候選行程。

在各筆相符流量的 **Supporting frames** 下點選封包編號，即可在 **Packet lineage** 查看該封包記錄的候選行程及單一封包篩選條件。**Only selected process** 表示擷取資料明確標記該封包只有所選行程。**Shared candidates** 會列出同一封包的其他已知候選行程。**Exclusivity unknown** 表示現有紀錄不足以判定是否有其他行程。

![封包 #2 的 Packet lineage 對話框：列出兩個共用候選行程 browser · PID 4388（已選取）與 browser · PID 4391，下方是 tshark 單一封包篩選指令、Copy tshark 與 Download supporting PCAP](../images/workbench-v3/22-investigate-packet-lineage-processes.png)

*此畫面以一般檢視模式擷取自合成的 `docs-workstation.pcapng` 與 `docs-server.pcapng` 擷取檔組，因為隱私檢視會隱藏行程身分。*

在共用封包的 **Recorded process candidates** 中點選其他候選行程，即可查看相關偵測結果，以及是否有封包僅記錄該行程。點選結果可開啟對應卡片，點選端點可檢視相符流量，或選取 **View destinations on map** 開啟地圖。使用瀏覽器的上一頁可返回原封包與候選行程。

在 **Findings → Detector findings** 展開 **Related by process**，即可查看同一個擷取主機行程涉及的另一筆偵測結果。兩筆結果必須來自不同類別的偵測器，各自引用不同的封包，且引用的連線識別碼不可重疊。兩邊都至少要有一個只記錄單一行程的封包，且 PID、啟動時間、擷取區段與介面一致。點選任一邊的封包編號可開啟 **Packet lineage**；點選關聯結果的標題可查看其判定。同時記錄多個候選行程的封包會另外列出。關聯依據為已保留的證據，隱私檢視會隱藏這些連結。若舊版分析出現重新分析的提示，請重新分析原始擷取檔，以確認哪些封包只記錄了一個候選行程。

在 **Dashboard** 的世界地圖或地區清單選取目的地，在 **Processes on capture host** 展開行程名稱。點選符合條件的流量即可在 **Investigate → Raw data** 查看紀錄；點選偵測結果標題即可在 **Findings** 開啟該筆結果。地圖會依目前選取的通訊協定顯示雙向流量。**Shared candidate** 表示該筆結果引用的封包同時記錄了多個候選行程。**Linked by process** 表示另一筆偵測結果有獨立證據指向同一個行程執行個體。使用瀏覽器的上一頁可返回原先選取的目的地。

### 比對兩台端點的行程

在 **Analyze** 同批上傳兩台端點的 PCAPNG，並啟用封包解析。開啟 **Visualizations → Process connections**，選取兩份擷取檔。地圖一開始會將每份擷取檔顯示為一個主機節點，其下是各自的行程，並以連線串起有相符封包往來的行程，連線寬度表示通訊端組合數。使用節點上的 **Expand**（展開）與 **Collapse**（收合）逐層深入，預設順序為主機 → 行程 → IP → 連接埠 → PID。地圖上方的深入檢視順序控制項可將某一層級往前或往後移動、拖曳其標籤，或顯示與隱藏該層級，例如改從 IP 位址開始檢視。

![Visualizations 的 Process connections 子頁面：兩個擷取檔選單、通訊端組合與相符封包數量、深入檢視順序標籤，以及完整地圖；docs-server.pcapng 與 docs-workstation.pcapng 兩個主機節點都展開到行程層級，交換相符封包的行程之間以連線相連](../images/workbench-v3/18-visualizations-process-connections.png)

*此畫面以一般檢視模式擷取自合成的 `docs-workstation.pcapng` 與 `docs-server.pcapng` 擷取檔組，因為隱私檢視會隱藏行程身分。*

可拖曳節點調整位置，拖曳背景平移畫面。單純捲動滑鼠滾輪會捲動頁面；按住 ⌘/Ctrl 並捲動滾輪，或在觸控板上雙指縮放，才會縮放地圖。**Reset layout**（重設版面配置）會還原預設順序、顯示狀態與節點位置。順序、展開狀態與版面配置會依這組擷取檔儲存在此瀏覽器中。點選節點或連線，即可將下方的通訊端組合清單篩選為該項目對應的通訊端；再點選一次，或按 **Clear**（清除），即可取消篩選。選取通訊端組合後，可查看各行程的 PID，並點選封包編號開啟該檔案的 **Packet lineage**。

![Visualizations 的 Process connections 子頁面：工作站的 browser 行程依序展開到 192.0.2.10、TCP 52000 與 PID 4388，並選取該連接埠，Map selection 將通訊端組合清單篩選為 api-server ↔ browser 這組配對，並顯示其 TCP 連線證據](../images/workbench-v3/19-visualizations-process-connections-drill-down.png)

*此畫面以一般檢視模式擷取自合成的 `docs-workstation.pcapng` 與 `docs-server.pcapng` 擷取檔組，因為隱私檢視會隱藏行程身分。*

每張行程卡片會顯示 **Local socket**（本機通訊端），也就是該行程在自己主機上使用的位址與連接埠。PCAPNG 的行程記錄不含位址，因此本機通訊端會優先依擷取檔記錄的封包方向旗標判定；否則改以各擷取檔已儲存流量中較常出現的位址作為其本機位址，適用於兩份擷取檔偏向不同位址，或其中一份持平而另一份有所偏向的情況；兩者都無法判定時會顯示「not attributed」（未歸屬）。

系統先核對擷取檔的 SHA-256，再比對 TCP 或 UDP 封包。兩檔的傳送方向、位址與連接埠、鏈路類型、原始長度及擷取位元組必須一致，且該封包在各檔案中僅出現一次，時間差在兩秒內。NAT、鏈路標頭改寫、擷取長度差異、時鐘偏差或封包樣本不完整都可能影響配對。只有同一對封包在兩側各記錄一個明確的原生行程，才計入雙端 PID。每份 PCAPNG 上限為 64 MiB、100,000 個封包。

**Attach capture-time socket logs** 可在目前畫面補充行程名稱或 PID。每台主機各選一份含 `clients[].socket` 的 JSON，至少要有一筆通訊端、PID 和名稱與該端點的擷取記錄相符。畫面會標示哪些資訊來自通訊端紀錄。點選封包編號仍會開啟原始封包的證據。


## 設定並執行分析

**Run setup** 摘要列出已保存的分析設定、對外連線政策、執行與略過的階段、OSINT 數量上限與自動儲存方式。要修改預設設定，先選取 **Edit settings**，並在開始分析前選取 **Save changes**。**Generate AI threat report** 只控制這次提交是否產生選用的文字報告。

### 對外連線政策（Egress policy）

新分析預設採用 **Offline** 政策，避免在分析未受信任的擷取檔時，意外將封包中的 IP、網域或內容外洩至外部 DNS、OSINT 或雲端 AI 服務。您可以在 **Settings** 儲存政策（`cfg_egress_policy`），並在 **Analyze → Upload & configure** 選擇這次提交的政策。工作執行時，工作行程會套用提交時選擇的政策與當時已儲存的政策中較嚴格的一項。若未儲存政策，工作行程會查閱環境變數 `PCAP_HUNTER_EGRESS_POLICY`。例如，已儲存的政策若為 **Offline**，即使提交時選擇 **Full**，仍會以 **Offline** 執行。

| 政策 | 反向 DNS（PTR） | OSINT 情資豐富化 | 雲端 AI／訂閱模式 CLI | 本機 LLM（loopback／`host.docker.internal`／RFC1918／ULA） |
| --- | --- | --- | --- | --- |
| **Offline** *（預設）* | 略過 | 略過 | 封鎖 | 允許 |
| **Intel only** | 允許（有上限） | 允許 | 封鎖 | 允許 |
| **Full** | 允許（有上限） | 允許 | 允許 | 允許 |

- **升級提醒：** 只有在尚未明確保存 `cfg_egress_policy`，**且**已保存設定中包含至少一組既有對外連線憑證——任一 OSINT 金鑰（`cfg_otx_key`、`cfg_vt_key`、`cfg_abuseipdb_key`、`cfg_greynoise_key`、`cfg_shodan_key`）、`cfg_openai_cloud_key`（OpenAI 雲端）、`cfg_anthropic_key`（Anthropic），或雲端訂閱模式（`openai`／`anthropic` 設為 `subscription`）——時，工作台才會顯示升級提醒；一旦明確保存任何 `cfg_egress_policy`，提醒即不再顯示。唯一排除在觸發條件外的是 `cfg_openai_key`（舊版欄位名稱，對應本機 **LM Studio** 金鑰，在 **Offline** 下仍可使用）；另請留意，僅由環境變數提供而未保存於設定檔中的金鑰不會觸發這項設定檔升級提醒。
- **略過項目與稽核記錄：** 在 **Offline** 政策下，OSINT 與 PTR 查詢會被略過；在 **Offline** 或 **Intel only** 下，雲端 LLM 報告（包含 OpenAI／Anthropic 訂閱模式 CLI）會被封鎖並記錄 `cloud_llm_blocked_by_egress_policy` 警告。**Run setup**、**Findings** 與 **Coverage & gaps** 會明確列出被政策略過的階段，而非留下無聲空白。新的工作台與 API 分析會儲存對外連線收據，記錄生效的政策、PTR 查詢次數、各 OSINT 供應商請求數、LLM 端點類別與呼叫狀態，以及 `capture_metrics.egress.capture_execution`（`container` 或 `in-process`）。

手動執行 WHOIS／RDAP 查詢、載入模型清單或檢查訂閱時，會套用 **Settings → Threat intelligence** 中已保存的預設政策。若未保存，則使用部署環境變數 `PCAP_HUNTER_EGRESS_POLICY`。**Offline** 會封鎖這些操作。**Intel only** 允許 WHOIS／RDAP 查詢及載入本機端點的模型清單。載入雲端模型清單或檢查訂閱前，請先保存 **Full** 政策。
離線分析仍可使用已設定的本機 LLM 產生報告。

### 擷取解析隔離

預設每個工作台或 API 擷取分析都使用獨立的暫用 Docker 容器。容器停用網路，以唯讀根檔案系統執行，並以唯讀方式掛載擷取快照。TShark 加上 `-n`，Zeek 帶入 `ZEEK_DNS_FAKE=1`，解析器的子行程，其環境變數與資源均受限制。政策允許的情資查詢及報告生成由工作服務在解析後執行。無法啟動解析容器時，工作會失敗。代理程式擷取分析使用獨立的離線啟動器。

在主機上開發時，可明確設定 `PCAP_HUNTER_CAPTURE_EXECUTION=in-process`，啟用無容器隔離的行程內解析。只有在 macOS 或 Windows 原生執行的 Python 行程，才能在有 Docker socket 的情況下啟用此模式。在 Linux（包括容器）上，若已設定或可偵測到 Docker socket，工作服務會在啟動時及每次執行解析指令前封鎖行程內解析。Linux 開發者可使用預設的容器模式，或在無法存取 Docker socket 的環境中使用行程內模式。工作服務會在啟動時及執行每筆行程內擷取分析時記錄警告。分析會將 `capture_metrics.egress.isolation` 記為 `none`，並顯示在 **Reports → AI threat report** 的 **Network egress** 區塊。

### 封包深度設定、工作期限與涵蓋範圍

在 **Settings → Analysis pipeline**，**Fast triage** 解析前 50,000 個封包，**Balanced** 解析前 200,000 個，**Deep inspection** 則取消封包數量上限（`0`）。可編輯的 **PyShark packet limit** 設定相同的解析深度；其他階段不一定只檢查相同範圍。每條流的時間戳記與長度樣本最多保留 5,000 筆，但實際流量筆數及起訖時間仍會保留。較深的解析需要更多時間和記憶體。

- **工作期限與部分結果：** 每個分析工作都有總執行時間上限（`JOB_DEADLINE_SECONDS`，預設 **1,800 秒／30 分鐘**）。達到期限時，工作服務會停止隔離解析容器，保留可通過驗證的已完成檢查點，並略過剩餘的選用階段。完成的部分結果會附上 `job_deadline` 警告。解析提前結束且有可用檢查點時，可能顯示 `parser_result_incomplete`。
- **階段資源上限：** HTTP 酬載提取每次執行最多保留 1,000 個檔案、單檔上限 100 MiB、總計上限 1 GiB，會依 SHA256 去重複，並以加上標頭的 gzip 格式（`.carved.gz`）包裝儲存，避免原始惡意檔案直接以可執行形式留在磁碟上。YARA 掃描有 600 秒的總時間預算。反向 DNS 僅查詢前 50 個熱門公開 IP，每筆逾時 2 秒、總計 10 秒，連續 3 次逾時即啟動熔斷。
- **涵蓋範圍回報：** **Run queue** 會顯示失敗或取消的擷取檔及其原因。分析完成後，**Investigate → MITRE ATT&CK → Coverage & gaps** 會區分已執行、被政策略過、逾時及未記錄的階段。部分封包解析或被略過的階段，會限制「未發現結果」所能代表的意義。

## 分析管道階段

佇列會顯示以下十個階段。計數之後，封包解析與 Zeek 會平行執行；準備好輸入資料後，DNS、TLS、信標偵測與酬載提取也可同時執行。TLS 優先使用 Zeek 憑證資料；需深入擷取且同時啟用 HTTP 酬載提取時，兩個階段共用一次 TShark 讀取。若受對外連線政策、工作期限、缺少工具、資料來源、規則、金鑰或模型影響，階段可能被略過或產生警告。

| 階段 | 主要可檢視結果 |
| --- | --- |
| Packet counting | 擷取檔的封包總數，以及進度與涵蓋範圍的基準。 |
| Packet parsing | 流、端點、通訊協定、封包時間與有上限的重播樣本。 |
| Zeek processing | 核心記錄（`conn.log`、`dns.log`、`http.log`、`ssl.log`）與選用記錄（`files.log`、`notice.log`、`weird.log`、`x509.log`）；會呈現 Zeek `notice.log` 警示、偵測 `http.log` 異常（IP 字面值 `Host`、罕見 User-Agent、週期性 POST URI、明文 Basic 驗證）、擷取 `files.log` 檔案雜湊（與提取檔雜湊一併匯出為 IOC），並持久化保存 JA3／JA3S 證據。 |
| DNS analysis | 查詢網域，以及 DGA、通道與 fast flux 等訊號。 |
| TLS certificates | 擷取檔有 TLS 握手時的憑證中繼資料與驗證警示。 |
| Beaconing | 依週期性排序的候選流量（涵蓋單一流量與跨連線聚合）；時間規律本身無法證明是命令與控制。 |
| HTTP carving | 可擷取的 HTTP 內容（以 `.carved.gz` 包裝儲存）及其 SHA256 雜湊值。 |
| YARA scanning | 有擷取檔案與適用規則時，對檔案執行規則比對的結果。 |
| OSINT enrichment | 在對外連線政策允許且已設定金鑰時，對符合條件的指標取得情資。 |
| LLM report | 根據經過清理的分析證據產生選用的文字報告（本機 LLM 可於 Offline 使用；雲端 LLM 須啟用 **Full** 政策）。 |

## 檢視結果

### 儀表板、視覺化與發現

**Findings** 顯示目前的風險摘要、已記錄階段數量、因對外連線政策略過的階段提示、偵測發現（附可篩選清單的嚴重程度與偵測器分布圖），以及前往涵蓋範圍、情資、流量和已保存報告的連結。**Dashboard** 最上方是彙總的世界流向地圖，其後依序為擷取指標、風險與偵測狀態、**Traffic at a glance**（各通訊協定占已解析位元組的比例、目的地國家，以及流量最大主機的傳送／接收比例），以及 Top 10 IP／網域。選取通訊協定或國家可篩選地圖；選取主機或 Top 10 項目會在 Investigate 開啟其深入檢視。跨指標關聯結果（包含 IPv6、JA3、fast flux、TLS、YARA 與 DNS 訊號）與攻擊時間軸會隨每筆分析持久化保存，使 Dashboard、Visualizations、Findings 與 PDF 報告內容一致。

**Visualizations** 讓每張深入分析圖表各有一個全寬頁面：**Sankey flow**、**Network graph**、**Process connections**、**Packet sizes**、**Inter-arrival times**、**Traffic heatmap** 與 **Attack timeline**。每個頁面都有 **Export current chart**，唯獨 Process connections 使用自己的控制項（請見[比對兩台端點的行程](#比對兩台端點的行程)）。攻擊時間軸是空的，不代表沒有發生任何事；請到 Findings 與 Investigate 查看偵測結果。Dashboard 的地圖、通訊協定與國家選取項目不會篩選這些頁面。

地圖、通訊協定與國家的選取項目會篩選地圖；清除篩選後可回到完整的視覺摘要。擷取檔大小、已解析流的位元組數及重播樣本長度是不同的數值，畫面會分別標示。儀表板與視覺化頁面的圖表及摘要下載的是 JSON 資料，不是封包檔。

### 證據、流量與威脅情資

在 **Investigate** 使用 **Saved analysis** 選取較早完成的分析；預設顯示最新分析，在 Investigate 各頁面之間切換時會保留此選擇。**Investigate → Evidence** 可依指標值與類型完全比對查詢*已保存的完整清單*（包含 IP、網域、URL、JA3 指紋，以及酬載提取與 Zeek `files.log` 的檔案雜湊），每頁顯示 100 筆，並提供符合筆數與前後翻頁。選取紀錄後，清單旁會開啟深入檢視：地理位置、流量與傳送／接收位元組、威脅情資判定、提及該指標的偵測、最相關的已保存流量（選取對端可繼續深入檢視），以及流量重播、WHOIS/RDAP、封包溯源與複製數值等動作。在 **Raw data** 選取流量，會開啟流量深入檢視，兩端點皆可一鍵深入檢視。**Raw data** 提供已保存的流量清單、Zeek 記錄樣本（包含出現時的 `notice.log`、`http.log` 與 `files.log`）與持久化保存的 JA3／JA3S 紀錄，並可依來源 IP 與通訊協定完全比對篩選。重新開啟分析時使用已儲存的 JA3 證據。預設的隔離工作會在 SQLite 保留 Zeek 摘要與樣本，並在工作結束時丟棄完整記錄。即使已保存清單完整，原始封包也可能只經過部分解析；查無資料不能證明原始擷取檔沒有該項活動。

**Investigate → Traffic** 最上方是整份擷取檔的流量總覽（各通訊協定流量數、主要通訊端與流量時間軸），其下將已解析的通訊協定位元組數，與有上限的封包樣本重播並列。可以依 IP、通訊協定、時間範圍或排除私有位址來篩選重播，並播放、暫停、逐筆查看事件。樣本數與截斷標示可解釋重播總量為何不同於整份擷取檔。**Additional traffic views** 中的每個連結會開啟對應的 **Visualizations** 頁面，或 Dashboard 的世界地圖或 Top 10，並將鍵盤焦點移到該處。**Investigate → Threat intel** 將供應商設定狀態與僅觀測到、或已取得情資的指標分開顯示。選取 IP 或網域可查詢 WHOIS/RDAP；這項互動查詢本身可能使用網路。

### ATT&CK 假設與案件註記

**Investigate → MITRE ATT&CK** 開啟時顯示 **Findings** 分頁，列出從網路證據推得的技術假設、信心分數及已有的處置狀態。開啟一列可查看支持證據與限制；在 **Coverage & gaps** 分頁檢查缺少哪些輸入資料或因政策略過的階段。目前工作台**只顯示**處置狀態，沒有編輯控制項。請到 **Cases → Notes** 記下驗證、誤報判斷及處理決定。單憑網路證據不能證明端點執行了某項技術。在隱私檢視中，**Technique evidence JSON** 下載檔會以 `[NOTE REDACTED]` 取代與假設一同保存的分析人員註記，技術 ID、處置狀態與信心分數則保留。

### 封包溯源與偵測處置

在支援的偵測項目或證據列開啟 **Packet lineage**，可複製篩選條件或下載支持證據的 PCAP ZIP。ZIP 內含 `supporting.pcapng` 與清單，記錄擷取檔雜湊、顯示篩選器、封包數及截斷或搜尋不完整的標記。原始擷取檔必須仍可存取，而且雜湊須與已儲存紀錄相符。[支持證據 PCAP 匯出](../API.md#supporting-pcap-export)

在 Docker 環境中，共用的工作服務會在獨立且停用網路的容器內執行每次匯出。工作服務為匯出保留一個專用工作行程。每把 API 金鑰或本機工作台最多可保留兩個匯出請求，每個資料庫合計最多四個。匯出佇列已滿，或等待匯出工作行程達 10 秒時，服務會傳回 HTTP 503，可稍後重試。

可在主 **Findings** 畫面對偵測項目選取 **Mark benign**，並記錄理由與套用範圍。工作台會顯示抑制狀態並保留原始偵測紀錄。ATT&CK 技術處置與案件註記是個別功能。

## 案件與資料保留

每次從 Analyze 提交分析都會自動建立案件。**Cases** 可搜尋案件、建立空白案件、開啟案件的 **Analyses**、**Notes** 與 **IOCs** 分頁，以及在 Investigate 開啟已保存的分析。重新整理頁面或重啟服務後，從清單再次選取案件即可重新開啟；清單會顯示狀態與嚴重程度，但此工作台沒有關閉案件或重新開啟案件狀態的編輯功能。註記會存入案件。案件的 IOCs 分頁只顯示目前分析已載入的紀錄；完整的已保存清單請使用 **Investigate → Evidence**。

### 資料保留期限（TTL）與 `PCAP_HUNTER_PRESERVE_SAVED_DATA`

**Settings → Data & retention** 只顯示保留數量，不提供刪除功能。自動清理分別在兩個不同位置觸發：

- **整合 API 每小時清理（僅限 `pcap-hunter-api`）：** 每小時保留期限掃描**僅**由整合 API 的生命週期排程。若為**純 UI 部署**（例如 `make run-web` 或僅啟動 `pcap-hunter-ui` 而未啟動 `pcap-hunter-api`），舊的上傳擷取檔、快取 PDF、已完成工作與過期案件**不會**有每小時自動清理，只會執行分析管道的單次執行目錄清理。
- **分析管道清理：** 隔離工作結束時會丟棄完整的 Zeek 記錄。以行程內模式執行 Zeek 時會清除超過 7 天的本機 Zeek 目錄。重新執行酬載提取時，也會清除到期的提取目錄。在 Compose 中，請在 `pcap-hunter-api` 和 `pcap-hunter-jobs` 設定相同的 `PCAP_HUNTER_CARVED_TTL_DAYS`。

將下列任一可設定的 TTL 環境變數設為 `0`，即可永久保留該類別（Zeek 單次執行目錄則固定為 7 天）：

| 類別 | 環境變數 | 預設值 | 執行位置 | 說明 |
| --- | --- | --- | --- | --- |
| 持久化案件與證據 | `PCAP_HUNTER_CASE_TTL_DAYS` | `0`（永久） | API 每小時清理 | `PCAP_HUNTER_PRESERVE_SAVED_DATA=1`（Compose 預設啟用）**只**保護 API 清理中的已保存案件不會過期。持久化案件證據（分析中繼資料、Zeek 顯示樣本、JA3／JA3S 證據、關聯分析、時間軸與 IOC）保存在 SQLite 中。 |
| 上傳的原始擷取檔 | `PCAP_HUNTER_CAPTURE_TTL_DAYS` | `7` 天 | API 每小時清理 | 未設定時回退至 `PCAP_HUNTER_API_PCAP_TTL_DAYS`；執行中或佇列中的工作檔案不會刪除。純 UI 部署不會自動清理。 |
| 提取檔與執行目錄 | `PCAP_HUNTER_CARVED_TTL_DAYS` | `30` 天 | API 每小時清理＋下次酬載提取 | 未設定時回退至 `PCAP_HUNTER_API_ARTIFACT_TTL_DAYS`；不受 `PCAP_HUNTER_PRESERVE_SAVED_DATA=1` 影響。 |
| 主機的原始 Zeek 記錄目錄 | *（固定 7 天）* | `7` 天 | 下次以行程內模式執行 Zeek 時 | 隔離工作結束時會丟棄完整記錄。已儲存的案件證據保留於 SQLite。 |
| 快取 PDF 與已完成工作 | `PCAP_HUNTER_API_ARTIFACT_TTL_DAYS`／`PCAP_HUNTER_API_JOB_TTL_DAYS` | `30` 天 | API 每小時清理 | 快取 PDF 可依需要重新產生。純 UI 部署不會自動清理。 |

在 Docker Compose 部署中，`PCAP_HUNTER_PRESERVE_SAVED_DATA=1` 只保護 **SQLite 中的已保存案件**（即使設定了 `PCAP_HUNTER_CASE_TTL_DAYS`）。原始上傳檔及提取檔仍採用各自的保存期限。若要明確刪除案件，具有 `full` 權限的維運人員可呼叫經驗證的整合 API `DELETE /api/v1/cases/{case_id}`。若該案件有正在執行的工作，會回傳 HTTP `409` 阻止刪除；否則端點會先刪除案件的資料庫紀錄，並回傳 HTTP `204` 確認**資料庫刪除完成**。隨後的磁碟檔案清理採**盡力而為（best effort）**模式：系統會嘗試刪除上傳目錄下的擷取檔（預設為 `data/api_uploads/`，可用 `PCAP_HUNTER_API_UPLOADS_DIR` 調整）（`<case_id>.pcap` 與 `<case_id>_<n>.pcap|pcapng`）、快取 PDF（`data/reports/<case_id>.pdf` 與 `.pdf.findings`），以及符合名稱的 `data/zeek/<case_id>_<hex8>/` 與 `data/carved/<case_id>_<hex8>/` 執行目錄。回傳 `204` 並不保證所有檔案都已自磁碟移除（例如權限不足時可能殘留），而透過既有容器路徑提交的擷取檔（`POST /api/ui/paths`）亦不在此清理範圍內。操作前請閱讀[案件刪除規格](../API.md#case-management)。代理程式憑證不能刪除案件。

## 報告與匯出

**Reports → Full report**（Reports 的第一個頁面）會在工作台中以網頁呈現與 PDF 相同的報告，旁邊提供 **Download PDF**。**Open in new tab** 會在獨立頁面開啟報告，也可以從該頁列印；**Re-render** 會依最新的已保存資料重新產生。此頁與 PDF 相同，使用工作台中選取的分析：預設為最新一筆，也可以是在 **Investigate → Saved analysis** 選取或從 **Cases** 開啟的分析。頁面不執行任何指令碼、不發出網路請求；因含有擷取檔 IP 與案件資訊，隱私檢視模式下會隱藏。

![Reports 的 Full report 子頁面：以工作台頁面呈現合成雙擷取檔批次的報告，上方有 Re-render、Open in new tab 與 Download PDF](../images/workbench-v3/23-reports-full-report.png)

*此畫面以一般檢視模式擷取自合成的 `docs-workstation.pcapng` 與 `docs-server.pcapng` 擷取檔組，因為隱私檢視會隱藏 Full report。*

**Reports → AI threat report** 顯示已保存的文字報告（若已產生）、證據涵蓋範圍及對外連線資訊。若模型回傳通過驗證的引用式報告，可依引用項目查對已儲存的證據。呈現報告時，外部連結會進行無害化處理（defang），內嵌圖片則改顯示為 `[image omitted]`，避免報告文字誘發瀏覽器對外連線。**Refresh** 只會重新載入已保存的狀態，不會啟動新的 LLM 工作。即使沒有文字報告，仍可查看與匯出確定性的分析證據。由於文字可能以標籤替換無法辨識的方式描述地點或人物，隱私檢視會隱藏文字報告與各項主張的內容，僅保留主張的驗證結果、證據涵蓋範圍及對外連線資訊。

- **Download PDF：** 會以**工作台中選取的分析**（即 Full report 顯示的分析）產生或取得快取的 PDF。整合 API 的 `GET /api/v1/cases/{case_id}/report.pdf` 預設使用該案件最新的一筆分析，請求帶有 `analysis_id` 時則使用指定的分析。產生 PDF 需要 Docker 已內建的繪製函式庫，並包含已保存的關聯分析、攻擊時間軸與儀表板圖表。PDF 產生器會直接嵌入 SVG 圖表。若有圖表轉換成 SVG 時失敗，**視覺化總覽（Visual Overview）** 會顯示省略的圖表數量，報告的其他內容仍可產生。
- **Reports → Exports：** 提供 PDF 報告（含儀表板）、Markdown 文字報告、完整的已保存證據及流量 JSON，以及目前分析的證據 CSV 清單（包含提取檔與 Zeek `files.log` 的檔案雜湊）等下載卡片。瀏覽器匯出超過 20 MiB 時會停止，請縮小查詢範圍或改用 API 分頁取得。在隱私檢視中無法下載 Markdown 與 PDF 報告；Dashboard 的 **Export dashboard** 則會以 `[NARRATIVE REDACTED]` 取代文字報告、AI 摘要與每一項主張的內容。隱私檢視下的下載檔也會以 `[NOTE REDACTED]` 取代 ATT&CK 分析人員註記，並以 `[RULE METADATA REDACTED]` 取代 YARA 比對結果的規則中繼資料（含自訂欄位）；規則名稱、標籤與比對數量則保留。已保存的 ATT&CK 處置狀態若不是工作台提供的三種之一，會寫成 `[DISPOSITION REDACTED]`。分段保存的大型證據紀錄與完整紀錄的處理方式相同，分段的定位字串也不會出現規則作者自訂的中繼資料鍵名。
- **MITRE 與整合 API 匯出：** **Investigate → MITRE ATT&CK → Exports** 提供 ATT&CK Navigator 圖層與技術證據 JSON。獨立的[整合 API](../API.md#ioc-feed) 另提供 JSON、CSV 與 STIX 格式的 IOC feed（包含檔案雜湊）。

## 設定選用服務

### LLM 與報告

在 **Settings → LLM & reports** 選擇 **LM Studio**、**OpenAI** 或 **Anthropic**。使用 LM Studio 時，先啟動本機伺服器並設定 OpenAI 相容的 base URL；Docker 對主機伺服器的預設值是 `http://host.docker.internal:1234/v1`（在 **Offline** 對外連線政策下亦可使用）。使用雲端供應商時，選擇 **API key**、輸入供應商金鑰與模型，或按 **Load model list**，並將預設或單次執行的對外連線政策設為 **Full**。設定報告語言與上下文視窗，最後選取 **Save changes**。瀏覽器不會重新顯示已保存的祕密值；金鑰會以 `pcap-hunter-config-keys` 中的金鑰加密保存，且若將供應商 base URL 改指不同主機卻未重新輸入金鑰，系統會自動清除原本保存的金鑰。

Anthropic 的 **Subscription** 模式使用您已登入的 `claude` CLI，須設定為 **Full** 政策。Codex 0.174.0 即使停用清單中的所有功能，`unified_exec` 仍會啟用。在確認 Codex 可停用所有工具前，無法透過 Codex 訂閱產生報告。先在主機安裝並登入，選擇供應商與驗證模式，視需要填入模型，再選取 **Check subscription**。使用 Docker 時，須先在主機執行 `make subscription-bridge`；主機開發模式則直接執行本機 CLI。橋接程式使用受保護的權杖，將經過清理的報告輸入交給停用工具功能的 CLI。Linux 及資料目錄搬移的設定請參閱[訂閱模式說明](README.md#llm-訂閱模式)。仍須遵守方案使用量限制與供應商條款。

### OSINT 與 YARA

在 **Settings → Threat intelligence**，可填入 VirusTotal、AbuseIPDB、GreyNoise、OTX 或 Shodan 的金鑰，並設定要查詢的熱門公開 IP 數量（預設 50；`0` 代表全部）。快取可以重用近期結果。新分析開始前請先保存設定，並將對外連線政策設為 **Intel only** 或 **Full**；情資查詢會連線到外部服務，缺少供應商涵蓋範圍不等於供應商回報無異常。**Settings → Tools & YARA** 顯示 Zeek／TShark 偵測狀態（v3 設定 API 會以 HTTP 422 拒絕手動覆寫 `cfg_zeek_bin`／`cfg_tshark_bin`），也可指定遞迴掃描 `.yar`／`.yara` 規則的目錄。規則比對需要擷取出的檔案及適用規則。

## API 金鑰與代理程式存取

**Settings → API access** 僅提供資訊；React 工作台不能建立或顯示整合金鑰。獨立的 8000 連接埠服務可使用啟動用的 `PCAP_HUNTER_API_KEY`／`PCAP_HUNTER_FEED_KEY`，或透過經驗證的管理 API 維護資料庫中的 `phk_` 金鑰。舊版 Streamlit 介面有 **API Keys** 分頁；v3 工作台沒有這個分頁。詳見[驗證及金鑰管理](../API.md#api-key-management)。8501 連接埠的 `/api/ui/*` 路由供本機瀏覽器使用，不是對外整合介面。

**Settings → Agent access** 可為指定案件及權限建立另一種會到期的 `pha_` 憑證。憑證只顯示一次，請立即複製；完成後可在同一畫面撤銷。代理程式提交的擷取檔會交由隔離的離線工作行程分析，不執行 OSINT 或 LLM 呼叫。限案件範圍的 REST API 位於 8000 連接埠；MCP 僅提供 API 容器內的**本機 stdio 轉接器**，沒有遠端 MCP 端點。請參閱[代理程式設定、限制及範例](AGENT_USAGE.md)。

## 疑難排解

| 現象 | 檢查與處理方式 |
| --- | --- |
| 升級後 OSINT、rDNS 或雲端 AI 被略過 | 新分析預設採用 **Offline** 對外連線政策。請在 **Settings** 或 **Analyze → Upload & configure** 改選 **Intel only**（rDNS + OSINT）或 **Full**（另開放雲端 AI）。 |
| 要求輸入啟動權杖，或 `/api/ui/*` 回傳 `401` | 已啟用 `PCAP_HUNTER_UI_AUTH=token` 或 `PCAP_HUNTER_UI_TOKEN`。請開啟 `pcap-hunter-ui` 啟動記錄中的可重複使用 `/?token=...` 網址（或自選金鑰）以建立工作階段 Cookie；若剛修改 `docker-compose.yml`，請以 `docker compose up -d pcap-hunter-ui` 重建容器。 |
| 顯示 Tool check needed，或缺少封包／Zeek 階段 | 開啟 **Settings → Tools & YARA**。主機安裝可執行 `make doctor`，或使用內含工具的受支援 Docker 映像檔。解讀結果前請檢查 **Coverage & gaps**。 |
| 上傳遭到拒絕 | 確認副檔名為 `.pcap`／`.pcapng`、檔案非空且格式有效、未超過伺服器上限（預設單檔 2 GiB、每批 5 GiB、50 個檔案），並確認上傳目錄有足夠可用空間（預設為 `./data/api_uploads`，可用 `PCAP_HUNTER_API_UPLOADS_DIR` 調整）。Linux 主機請確認綁定路徑對 `uid 1000` 可寫入（例如 `sudo chown -R 1000:1000 <綁定路徑>` 或等效授權）。使用路徑提交時，必須是容器**內部**可見且允許的路徑。 |
| 分析完成但出現 `job_deadline` 警告 | 分析超過 `JOB_DEADLINE_SECONDS`（預設 1,800 秒）。已取得的結果會部分保存；可改用較低封包上限（**Fast triage**／**Balanced**）或調高 `JOB_DEADLINE_SECONDS`。 |
| 工作失敗或磁碟空間不足 | 查看 **Analyze → Run queue** 的個別失敗原因，並檢查 `./data`（或 `PCAP_HUNTER_DATA_BIND`）、Docker 儲存空間及 `pcap-hunter-upload-tmp`（工具暫存空間）。手動清理前，先匯出需要保留的案件資料。 |
| 還原後已保存的 API 金鑰無法讀取 | 確認 `pcap-hunter-home` 與 `pcap-hunter-config-keys` 來自同一份備份，並依上方的服務停止與還原步驟操作。 |
| 無法連接 LLM | 可先關閉選用的 AI 報告，執行確定性的分析。LM Studio 須啟動伺服器並核對 Docker 主機 URL；雲端金鑰須核對端點、模型、金鑰，並將對外連線政策設為 **Full**；訂閱模式須啟動主機橋接程式、設為 **Full** 政策，並使用 **Check subscription**。 |
| 無法下載 PDF 或圖表被省略 | 使用內含 PDF 函式庫的 Docker 執行環境，或檢查主機的 WeasyPrint／Pango 安裝。若有 SVG 圖表轉譯失敗，視覺化總覽會顯示省略數量。案件必須有已完成且保存的分析。 |
