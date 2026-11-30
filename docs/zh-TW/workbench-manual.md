# PCAP Hunter v3 工作台使用手冊

> [English](../en/workbench-manual.md) · [Streamlit 舊版手冊](USER_MANUAL.md)說明的是 `make run` 介面。

第 3 版工作台是透過 8501 連接埠提供的 React 介面，主要區域包含 **Analyze**、**Dashboard**、**Findings**、**Investigate**、**Reports**、**Cases** 與 **Settings**。即使沒有 LLM 或 OSINT 金鑰，仍可執行封包分析並保存證據。偵測結果是需要回查原始流量的調查線索。

## 啟動工作台

請在儲存庫根目錄使用 Docker，這是受支援的安裝方式。映像檔內含經測試的 Zeek、TShark、Python 與 PDF 相依套件。

```bash
make docker-up
# 開啟 http://localhost:8501
```

Docker Compose 將工作台及獨立的整合 API（`http://localhost:8000`）繫結在本機 loopback 位址。主機的 `./data` 會掛載到容器的 `/app/data`；若要使用其他資料目錄，請在啟動前設定 `PCAP_HUNTER_DATA_BIND`。保存的設定存放於 `pcap-hunter-home` volume，加密金鑰則存放於獨立的 `pcap-hunter-config-keys` volume。備份或還原前須先停止兩個服務，並保留這兩個 volume。`make docker-down` 會停止服務。

若要在主機上開發，須先備妥 Python 3.13、應用程式相依套件、Node.js/npm 與原生分析工具，再執行 `make run-web`。這會建置並於 `127.0.0.1:8501` 提供相同的 React 工作台。`make run` 啟動的是舊版 Streamlit 介面。安裝細節請參閱 [README](../../README.md#installation)。

## 使用內附擷取檔完成第一次分析

儲存庫內附一個完全由合成資料組成的小型樣本：[`tests/fixtures/e2e_small.pcap`](../../tests/fixtures/e2e_small.pcap)。其中有範例 DNS、HTTP、短暫 TCP 連線及週期性 UDP 流量，但沒有 TLS 握手。此檔案位於您下載的儲存庫中，**不在**執行時的 Docker 映像檔內。

1. 開啟 **Analyze → Upload & configure**，從電腦選取該檔案。瀏覽器的檔案選擇器可讀取本機儲存庫，即使容器內沒有該檔案也可以上傳。
2. 第一次未設定模型時，先關閉 **Generate AI threat report**。本機封包分析不需要 OSINT 金鑰；無法取得的情資會顯示為涵蓋範圍缺口。
3. 選取 **Analyze capture**。工作台會切換到 **Run queue**，顯示每個工作的階段、進度及失敗原因。重新整理頁面或稍後再回來，不會中止背景工作；完成的分析會另外存入案件。
4. 完成後選取 **Review findings**，再查看 **Dashboard**、**Investigate → Evidence**、**Traffic** 與 **Cases**。此合成樣本沒有 TLS 握手，也不一定有情資結果，因此相關區塊可能是空的；這不代表其他擷取檔沒有威脅。

![v3 工作台的上傳與執行設定畫面](../images/workbench-v3/01-analyze.png)

## 加入擷取檔

將 `.pcap` 或 `.pcapng` 檔案拖曳到 **Analyze**，或使用檔案選擇器。瀏覽器最多接受 50 個非空白檔案、每個檔案 1 GiB、整批 5 GiB。伺服器也會檢查擷取格式與設定的大小上限。加入多個檔案時，系統會建立一個批次案件，並為每個檔案建立工作；如果部分工作失敗，只有已完成的工作會提供結果。

也可以輸入**容器內路徑**並選取 **Add path**。在標準 Docker 設定中，請把擷取檔放在主機掛載的 `./data` 目錄下，然後使用其 `/app/data/...` 路徑；伺服器只接受允許的擷取目錄內、可讀取的 PCAP/PCAPNG 檔案。上傳檔案與容器路徑必須分批提交。未掛載到容器的主機路徑無法直接使用。

## 設定並執行分析

**Run setup** 摘要列出已保存的分析設定、階段、OSINT 數量上限與自動儲存方式。要修改設定，先選取 **Edit settings**，並在開始分析前選取 **Save changes**。**Generate AI threat report** 只控制這次提交是否產生選用的文字報告；只要輸入資料與工具可用，封包、Zeek、偵測、YARA 與 OSINT 階段仍會執行。

### 封包深度設定與涵蓋範圍

在 **Settings → Analysis pipeline**，**Fast triage** 解析前 50,000 個封包，**Balanced** 解析前 200,000 個，**Deep inspection** 則取消封包數量上限（`0`）。可編輯的 **PyShark packet limit** 設定相同的解析深度；其他階段不一定只檢查相同範圍。每條流的時間戳記與長度樣本最多保留 5,000 筆，但實際流量筆數及起訖時間仍會保留。較深的解析需要更多時間和記憶體。階段清單只供查看；此版本沒有逐項開關偵測器的功能。

**Run queue** 會顯示失敗或取消的擷取檔及其原因。分析完成後，**Investigate → MITRE ATT&CK → Coverage & gaps** 會區分已執行、略過及未記錄的階段。部分封包解析或不可用的階段，會限制「未發現結果」所能代表的意義。

## 分析管道階段

佇列會顯示以下十個階段。計數之後，封包解析與 Zeek 會平行執行；準備好輸入資料後，DNS、TLS、beacon 與擷取 HTTP 內容也可同時執行。若缺少工具、資料來源、規則、金鑰或模型，階段可能被略過，或產生警告。

| 階段 | 主要可檢視結果 |
| --- | --- |
| Packet counting | 擷取檔的封包總數，以及進度與涵蓋範圍的基準。 |
| Packet parsing | 流、端點、通訊協定、封包時間與有上限的重播樣本。 |
| Zeek processing | 通訊協定記錄與後續偵測器使用的觀測資訊。 |
| DNS analysis | 查詢網域，以及 DGA、通道與 fast flux 等訊號。 |
| TLS certificates | 擷取檔有 TLS 握手時的憑證中繼資料與驗證警示。 |
| Beaconing | 依週期性排序的候選流量；時間規律本身無法證明是命令與控制。 |
| HTTP carving | 可擷取的 HTTP 內容及其雜湊值。 |
| YARA scanning | 有擷取檔案與適用規則時，對檔案執行規則比對的結果。 |
| OSINT enrichment | 已設定供應商時，符合條件的指標所取得的情資。 |
| LLM report | 根據經過清理的分析證據產生選用的文字報告。 |

## 檢視結果

### 儀表板與發現

**Findings** 顯示目前的風險摘要、已記錄階段數量，以及前往涵蓋範圍、情資、流量和已保存報告的連結。**Dashboard** 顯示擷取範圍、風險與偵測狀態、彙總的世界流向地圖、通訊協定與端點排名、熱門 IP／網域，以及流向、拓樸、時間軸和流量特徵圖表。地圖與圖表選取項目可以篩選連動的視圖；清除篩選後可回到完整的視覺摘要。擷取檔大小、已解析流的位元組數及重播樣本長度是不同的數值，畫面會分別標示。儀表板圖表與摘要下載的是 JSON 資料，不是封包檔。

### 證據、流量與威脅情資

在 **Investigate** 使用 **Saved analysis** 選取較早完成的分析；預設顯示最新分析。**Evidence** 可依指標值與類型完全比對查詢*已保存的完整清單*，每頁顯示 100 筆，並提供符合筆數、前後翻頁及紀錄詳細內容。**Raw data** 提供已保存的流量清單，可依來源 IP 與通訊協定完全比對篩選。即使已保存清單完整，原始封包也可能只經過部分解析；查無資料不能證明原始擷取檔沒有該項活動。

**Traffic** 將整份擷取檔已解析的通訊協定位元組數，與有上限的封包樣本重播並列。可以依 IP、通訊協定、時間範圍或排除私有位址來篩選重播，並播放、暫停、逐筆查看事件。樣本數與截斷標示可解釋重播總量為何不同於整份擷取檔。**Threat intel** 將供應商設定狀態與僅觀測到、或已取得情資的指標分開顯示。選取 IP 或網域可查詢 WHOIS/RDAP；這項查詢本身可能使用網路。

### ATT&CK 假設與案件註記

**MITRE ATT&CK → Findings** 列出從網路證據推得的技術假設、信心分數及已有的處置狀態。開啟一列可查看支持證據與限制；在 **Coverage & gaps** 檢查缺少哪些輸入資料。目前工作台**只顯示**處置狀態，沒有編輯控制項。請到 **Cases → Notes** 記下驗證、誤報判斷及處理決定。單憑網路證據不能證明端點執行了某項技術。

## 案件與資料保留

每次從 Analyze 提交分析都會自動建立案件。**Cases** 可搜尋案件、建立空白案件、開啟案件的 **Analyses**、**Notes** 與 **IOCs** 分頁，以及在 Investigate 開啟已保存的分析。重新整理頁面或重啟服務後，從清單再次選取案件即可重新開啟；清單會顯示狀態與嚴重程度，但此工作台沒有關閉案件或重新開啟案件狀態的編輯功能。註記會存入案件。案件的 IOCs 分頁只顯示目前分析已載入的紀錄；完整的已保存清單請使用 **Investigate → Evidence**。

標準 Compose 部署會在持久掛載中保留案件資料庫、原始擷取檔、報告、設定、Zeek／擷取輸出與代理程式證據；**Settings → Data & retention** 只顯示保留數量，不提供刪除功能。其他部署可以設定檔案／工作保留期限，快取的 PDF 可依需要重新產生。若要明確刪除案件，具有 `full` 權限的維運人員可呼叫經驗證的整合 API `DELETE /api/v1/cases/{case_id}`；此操作會移除案件及相關紀錄與檔案，執行中的工作則會阻止刪除。操作前請閱讀[案件刪除規格](../API.md#case-management)。代理程式憑證不能刪除案件。

## 報告與匯出

**Reports → AI threat report** 顯示已保存的文字報告（若已產生）及證據涵蓋範圍。**Refresh** 只會重新載入已保存的狀態，不會啟動新的 LLM 工作。即使沒有文字報告，仍可查看與匯出確定性的分析證據。

**Download PDF** 會以**該案件最新的一筆分析**產生或取得快取的 PDF；若先前在 Investigate 選了較舊的分析，下載前請核對案件。產生 PDF 需要 Docker 已內建的繪製函式庫。**Reports → Exports** 可下載 Markdown 文字報告、完整的已保存證據及流量 JSON，以及目前分析的證據 CSV 清單。瀏覽器匯出超過 20 MiB 時會停止，請縮小查詢範圍或改用 API 分頁取得。**Investigate → MITRE ATT&CK → Exports** 提供 ATT&CK Navigator 圖層與技術證據 JSON。獨立的[整合 API](../API.md#ioc-feed) 另提供 JSON、CSV 與 STIX 格式的 IOC feed。

## 設定選用服務

### LLM 與報告

在 **Settings → LLM & reports** 選擇 **LM Studio**、**OpenAI** 或 **Anthropic**。使用 LM Studio 時，先啟動本機伺服器並設定 OpenAI 相容的 base URL；Docker 對主機伺服器的預設值是 `http://host.docker.internal:1234/v1`。使用雲端供應商時，選擇 **API key**、輸入供應商金鑰與模型，或按 **Load model list**。設定報告語言與上下文視窗，最後選取 **Save changes**。瀏覽器不會重新顯示已保存的祕密值；金鑰會加密保存。

OpenAI 與 Anthropic 的 **Subscription** 模式使用您已登入的 `codex` 或 `claude` CLI。先在主機安裝並登入，選擇供應商與驗證模式，視需要填入模型，再選取 **Check subscription**。使用 Docker 時，須先在主機執行 `make subscription-bridge`；主機開發模式則直接執行本機 CLI。橋接程式使用受保護的權杖，將經過清理的報告輸入交給停用工具功能的 CLI。Linux 及資料目錄搬移的設定請參閱[訂閱模式說明](../../README.md#llm-subscription-mode)。仍須遵守方案使用量限制與供應商條款。

### OSINT 與 YARA

在 **Settings → Threat intelligence**，可填入 VirusTotal、AbuseIPDB、GreyNoise、OTX 或 Shodan 的金鑰，並設定要查詢的熱門公開 IP 數量（預設 50；`0` 代表全部）。快取可以重用近期結果。新分析開始前請先保存設定；情資查詢可能連線到外部服務，缺少供應商涵蓋範圍不等於供應商回報無異常。**Settings → Tools & YARA** 顯示 Zeek／TShark 偵測狀態，也可指定遞迴掃描 `.yar`／`.yara` 規則的目錄。規則比對需要擷取出的檔案及適用規則。

## API 金鑰與代理程式存取

**Settings → API access** 僅提供資訊；React 工作台不能建立或顯示整合金鑰。獨立的 8000 連接埠服務可使用啟動用的 `PCAP_HUNTER_API_KEY`／`PCAP_HUNTER_FEED_KEY`，或透過經驗證的管理 API 維護資料庫中的 `phk_` 金鑰。舊版 Streamlit 介面有 **API Keys** 分頁；v3 工作台沒有這個分頁。詳見[驗證及金鑰管理](../API.md#api-key-management)。8501 連接埠的 `/api/ui/*` 路由供本機瀏覽器使用，不是對外整合介面。

**Settings → Agent access** 可為指定案件及權限建立另一種會到期的 `pha_` 憑證。憑證只顯示一次，請立即複製；完成後可在同一畫面撤銷。代理程式提交的擷取檔會交由隔離的離線工作程序分析，不執行 OSINT 或 LLM 呼叫。限案件範圍的 REST API 位於 8000 連接埠；MCP 僅提供 API 容器內的**本機 stdio 轉接器**，沒有遠端 MCP 端點。請參閱[代理程式設定、限制及範例](AGENT_USAGE.md)。

## 疑難排解

| 現象 | 檢查與處理方式 |
| --- | --- |
| 顯示 Tool check needed，或缺少封包／Zeek 階段 | 開啟 **Settings → Tools & YARA**。主機安裝可執行 `make doctor`，或使用內含工具的受支援 Docker 映像檔。解讀結果前請檢查 **Coverage & gaps**。 |
| 上傳遭到拒絕 | 確認副檔名為 `.pcap`／`.pcapng`、檔案非空且格式有效、未超過瀏覽器限制，並確認掛載資料目錄有可用空間。使用路徑提交時，必須是容器**內部**可見且允許的路徑。 |
| 工作失敗或磁碟空間不足 | 查看 **Analyze → Run queue** 的個別失敗原因，並檢查 `./data`（或 `PCAP_HUNTER_DATA_BIND`）與 Docker 儲存空間。手動清理前，先匯出需要保留的案件資料。 |
| 無法連接 LLM | 可先關閉選用的 AI 報告，執行確定性的分析。LM Studio 須啟動伺服器並核對 Docker 主機 URL；雲端服務須核對端點、模型與金鑰；訂閱模式須啟動主機橋接程式並使用 **Check subscription**。 |
| 無法下載 PDF | 使用內含 PDF 函式庫的 Docker 執行環境，或檢查主機的 WeasyPrint／Pango 安裝。案件必須有已完成且保存的分析。 |

## 本次發行的變動

**（changing in this release — see CHANGELOG）** 對外連線政策（offline／intel-only／full，預設 offline）、選用的 UI 啟動權杖、串流上傳、工作期限及資料保留 TTL 仍在本次發行中調整。依賴這些控制項前，請核對實際交付的 [CHANGELOG](../../CHANGELOG.md)、Settings 與 API 行為；本手冊不預設最終介面或預設值。
