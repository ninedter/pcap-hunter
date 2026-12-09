# PCAP Hunter

[![CI](https://github.com/ninedter/pcap-hunter/actions/workflows/ci.yml/badge.svg)](https://github.com/ninedter/pcap-hunter/actions/workflows/ci.yml)
[![Version: v3.1.0](https://img.shields.io/badge/version-v3.1.0-2563eb.svg)](../../CHANGELOG.md#310---2026-10-31)
[![Python 3.13](https://img.shields.io/badge/python-3.13-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](../../LICENSE)

> **[English README](../../README.md)**

**PCAP Hunter** 是一個 AI 增強的威脅獵捕工作台，旨在填補手動封包分析與自動化資安監控之間的鴻溝。它讓 SOC 分析師與威脅獵捕人員能夠從原始 PCAP 檔案中快速攝取、分析並提取可執行的情資。

透過結合業界標準的網路分析工具（**Zeek**、**TShark**）與**大型語言模型（LLM）**及 **OSINT** API，PCAP Hunter 將封包分析中繁瑣的部分——解析、關聯與情資豐富化——自動化，讓分析師能專注於偵測與回應。

![PCAP Hunter v3 儀表板，使用隱私安全的目的地標籤](../images/workbench-v3/02-dashboard.png)

所有最新工作區請見[版本 3 視覺導覽](#視覺導覽)。

> 公開文件與設計交付只使用 `[IP 01]`、`[HOST 01]`、`[CAPTURE 01]` 等不可逆替代標籤，不會嵌入原始位址、主機名稱、案件內容、擷取檔名、機密、電子郵件、本機路徑或精確住家位置。

📖 **[v3 工作台使用手冊（繁體中文）](workbench-manual.md)** | **[v3 Workbench Manual (English)](../en/workbench-manual.md)** | **[預先建置映像檔安裝指南](install-prebuilt-image.md)**

---

## 版本 3 新功能

- **全新的分析師優先工作台** — 正式環境 UI 改為響應式 React 應用程式，清楚區分 Analyze、Dashboard、Findings、Investigate、Reports、Cases 與 Settings。
- **比例穩定的世界地圖** — 目的地增加時仍保持完整視野，依縮放層級以洲、國家與城市聚合，同時保留所有底層端點。
- **精簡的目的地導覽** — 原本冗長的平面清單改為可展開的「洲 → 國家 → 城市 → 端點」階層，並自動開啟目前選取路徑。
- **跨視覺化連動** — 協定、時間軸、搜尋與地圖共用相同篩選狀態，任何一處互動都會同步更新其他流量檢視。
- **可用的深度分析捷徑** — 世界地圖、Top IP/網域、Sankey、網路圖、攻擊時間軸、直方圖與熱圖按鈕都會開啟並聚焦正確內容。
- **更大的地圖空間且不變形** — 桌面連線區域加高，地理投影會隨容器縮放，小螢幕仍維持可讀比例。
- **不再截斷調查文字** — 協定、主機名稱、識別碼、表格、圖例與圖表標記會自動換行或調整，不會無聲消失。
- **可持續的分析流程** — 執行進度、案件、發現、ATT&CK 假設、報告、匯出、OSINT 與原始證據都透過同一份工作台狀態保持連動。
- **隱私安全文件模式** — 明確啟用後，位址、主機名稱、案件、檔名、位置與其他敏感內容會改成不可逆替代標籤。
- **正式環境交付** — Docker 直接建置並提供 React 工作台，同時保留 Python 分析引擎、設定、OSINT 快取、案件資料與整合 API。

---

## 目錄

- [版本 3 新功能](#版本-3-新功能)
- [視覺導覽](#視覺導覽)
- [主要功能](#主要功能)
- [整合 API](#整合-api)
- [系統架構](#系統架構)
- [安裝](#安裝)
- [快速開始](#快速開始)
- [使用指南](#使用指南)
- [設定](#設定)
- [開發](#開發)
- [說明文件](#說明文件)
- [授權條款](#授權條款)

---

## 視覺導覽

以下畫面取自正式版本 3 React 工作台。文件隱私模式會在截圖儲存前，以不可逆方式替換位址、主機名稱、案件內容、擷取檔名、機密、電子郵件、本機路徑與精確位置。

### 1. Analyze — 上傳、設定與監看

載入單一擷取或批次檔案、確認 10 階段執行設定、選擇是否產生 AI 報告，並從執行佇列持續查看背景分析進度。

![PCAP Hunter v3 的 Analyze 工作區](../images/workbench-v3/01-analyze.png)

### 2. Dashboard — 連動的地理概覽

風險、流量、警示、信標候選與擷取狀態會先摘要呈現，再接到放大且比例正確的世界地圖。目的地依洲、國家與城市分組，右側可展開的區域階層仍保留每個底層端點。

![PCAP Hunter v3 的 Dashboard 工作區](../images/workbench-v3/02-dashboard.png)

### 3. Findings — 結論與後續行動

發現摘要會說明目前結論、持續顯示管道涵蓋範圍，並直接連到擷取涵蓋範圍、威脅情資、關聯流量與已儲存報告等後續工作。

![PCAP Hunter v3 的 Findings 工作區](../images/workbench-v3/03-findings.png)

### 4. Evidence — 可搜尋的指標清單

在目前批次中搜尋並篩選 IP、網域、雜湊與指紋。來源擷取、情境、評估、反向 DNS 名稱、WHOIS 查詢與 IOC 匯出都集中在同一份清單。

![PCAP Hunter v3 的 Evidence 工作區](../images/workbench-v3/04-evidence.png)

### 5. Traffic — 連動式視覺分析

協定、主要通訊端、時間軸、IP 與時間範圍共用同一組篩選狀態。調查可接續到世界地圖、Sankey 流程圖、網路圖、攻擊時間軸、直方圖或熱圖，不會遺失目前脈絡。

![PCAP Hunter v3 的 Traffic 工作區](../images/workbench-v3/05-traffic.png)

### 6. MITRE ATT&CK — 以證據為本的假設

網路觀察結果會以 ATT&CK 假設呈現，而不會當成端點執行的既定事實。分析師可在同一工作區檢視信心度、處置狀態、涵蓋缺口與匯出內容。

![PCAP Hunter v3 的 MITRE ATT&CK 工作區](../images/workbench-v3/06-mitre.png)

### 7. Threat intelligence — 保留供應商狀態的 IOC 分流

VirusTotal、AbuseIPDB、GreyNoise、OTX 與 Shodan 的涵蓋狀態，會和供應商「查無資料」清楚區分。IP 與網域分流會保留結論、ASN、組織、分數、情資豐富化狀態與 WHOIS 查詢入口。

![PCAP Hunter v3 的 Threat intelligence 工作區](../images/workbench-v3/07-threat-intel.png)

### 8. Raw data — 檢視底層證據

流量、DNS、TLS、JA3/JA3S、Zeek、提取酬載的中繼資料與 YARA 資料集都可直接檢視，並保留精確時間戳記、擷取來源、協定細節、封包數與位元組數。已儲存的 JA3 證據在過期的 Zeek 執行目錄被清除後依然可用；每次執行產生的提取檔則在超過 30 天後符合清除條件。

![PCAP Hunter v3 的 Raw data 工作區](../images/workbench-v3/08-raw-data.png)

### 9. Reports — 敘事與機器可讀交付

檢視已保存的 AI 威脅報告、以 **Refresh** 重新載入已保存狀態、確認納入的確定性證據來源與對外連線政策、下載 PDF，或切換到結構化匯出格式，全程不需要重新執行封包分析。

![PCAP Hunter v3 的 Reports 工作區](../images/workbench-v3/09-reports.png)

### 10. Cases — 可持續追蹤的調查案件

跨工作階段保存擷取、分析、IOC、嚴重程度、狀態、標籤與分析師筆記。可搜尋既有案件，也能直接從案件工作區開始新的分析。

![PCAP Hunter v3 的 Cases 工作區](../images/workbench-v3/10-cases.png)

### 11. Settings — 集中管理執行設定

集中管理 LLM 與報告、威脅情資供應商、管道階段、工具與 YARA、地圖位置、API 存取、資料保留與執行記錄。已儲存的機密維持唯寫狀態，並以加密方式保存。

![PCAP Hunter v3 的 Settings 工作區](../images/workbench-v3/11-settings.png)

---

## 主要功能

### AI 驅動的威脅分析
- **多供應商 LLM 支援** — **Settings → LLM & reports** 提供三種可互換的後端：
  - **LM Studio**（本地）— 隱私優先、適合實體隔離環境；報告採逐節產生以配合較小的上下文視窗。
  - **OpenAI**（雲端）— 單次完整上下文呼叫，一次送入全部證據語料產生報告。
  - **Anthropic**（雲端）— 透過官方 `anthropic` SDK 使用 Claude（`claude-opus-4-8`、`claude-sonnet-4-6`、`claude-haiku-4-5`），單次呼叫並支援串流。
  - OpenAI 與 Anthropic 支援 **API 金鑰** 驗證。Anthropic 也支援透過 Claude Code 使用自己的 **訂閱**。請見 [LLM 訂閱模式](#llm-訂閱模式)。
- **可設定的上下文預算** — 可選擇 10K–1M token 的模型視窗並採保守的 50% 輸入上限，或明確啟用無限制模式，一次送出所有已清理證據。
- **以證據為本的報告** — SOC 就緒的報告，包含嚴重程度校準評估、誤報意識、信心度修飾語、以真正 Markdown 表格呈現的風險矩陣，以及 IOC 摘要表。
- **LLM 選用的證據檢視** — 即使略過或無法使用模型，解析封包、流量、IOC、關聯、階段與警告證據仍然可見。
- **多語言報告** — 9 種語言與地區術語：英文、繁體中文（台灣）、簡體中文、日文、韓文、義大利文、西班牙文、法文、德文。
- **MITRE ATT&CK 分析** — 獨立的行為與涵蓋範圍工作區，將網路證據對應至版本化 ATT&CK 假設、連結適用的 Detection Strategy/Data Component、保存分析師處置並匯出 Navigator 圖層。
- **擷取品質遙測** — 封包/流量規模、解析涵蓋率、時間範圍、取樣上限、管道警告與偵測器可視性缺口會與發現一併保存。
- **攻擊敘事合成** — 將原始事件轉譯為連貫、可執行的資安事件故事。

### 跨指標關聯與風險評分
- **獨立互補公式** — 採用 `1 − Π(1 − wᵢsᵢ)`（貝氏獨立模型）取代線性加總，產生報酬遞減效果，同時讓多個弱訊號得以有意義地疊加。
- **分層佐證與強訊號下限** — 已確認的第一層 OSINT 偵測（如 VirusTotal 或 GreyNoise 惡意命中）會自動設定最低分數下限；單純的情境訊號維持在適中區間，而跨層級交叉佐證才會推升至高或嚴重等級。
- **廣泛訊號彙整** — 彙整 OSINT、信標偵測、DNS（DGA、通道、Fast Flux）、TLS／JA3、YARA、流量分析與 Zeek `notice.log`／`http.log` 異常訊號，涵蓋 IPv4 與 IPv6 指標。
- 為每個指標產生複合威脅分數與判定分類（嚴重 / 高 / 中 / 低），並隨每筆分析持久化保存關聯結果與攻擊時間軸。

### 流量分析與資料外洩偵測
- **資料外洩偵測** — 辨識每對來源/目的端的可疑外送：接收位元組比率（預設門檻：10:1，最低 1 MB）。
- **Port 異常偵測** — 標記非標準 Port 使用、C2 常見 Port（4444、5555、6666 等）及高位 Port 配對。
- **記憶體上限取樣** — 每條流量的封包時間戳記/長度取樣上限為 5,000 筆，而真實的位元組/封包總計與首見/末見時間仍維持精確。

### 多 PCAP 批次處理
- **多檔案上傳** — 同時上傳並分析多個 PCAP 檔案。
- **經驗證的串流檔案上傳** — 共用的串流 multipart 解析器會直接將請求區塊寫入 預設上傳目錄 `./data/api_uploads` 下的 `.pcap`／`.pcapng` 目標檔案，檢查單檔與批次上限及 Magic Bytes，若驗證或排程失敗會回滾已建立的檔案與暫存案件。
- **跨檔案關聯** — 偵測跨檔案共用的 IP、網域與 JA3 指紋。
- **合併儀表板** — 彙整結果，附逐檔案詳細資訊卡與批次摘要。
- **資源限制** — 每檔預設 2 GiB（可用 `PCAP_HUNTER_API_MAX_PCAP_BYTES` 調整）、每批最多 50 個檔案且總計 5 GiB；瀏覽器會讀取伺服器提供的上限。

### 並行管道執行
- **TShark 欄位解析 + Zeek 平行執行** — 兩個最重的階段透過 ThreadPoolExecutor 同時執行。
- **四路分析扇出** — 解析合流後，DNS、TLS、信標偵測與 HTTP 酬載提取全部同時執行。
- **每次執行的產物隔離** — Zeek 與酬載提取的輸出寫入 `data/zeek|carved/<case>_<uuid8>/`，同時執行的分析不會互相覆寫。超過 30 天的提取目錄會在下次執行提取時清除；超過 7 天的 Zeek 目錄會在下次執行 Zeek 時清除（即使啟用已儲存案件保留亦同；已保存的 JA3 證據留在資料庫中）。
- **子行程逾時保護** — 每個外部工具呼叫（zeek、tshark 計數/提取/TLS 萃取）都有明確的逾時上限。
- **Tshark `-c` 最佳化** — 封包上限直接在 tshark 層強制執行，I/O 零浪費。

### 深度封包檢測與流量分析
- **多引擎管道**：TShark 欄位解析提供細部封包資料，Zeek 提供協定日誌。
- **協定解析**：自動提取 HTTP、DNS、TLS/SSL、SMB 協定的中繼資料。

### Zeek 整合
- 上傳 PCAP 後自動執行 Zeek — 無需手動下指令。
- 解析並關聯核心 Zeek log（`conn.log`、`dns.log`、`http.log`、`ssl.log`），並在產生時一併收集 `files.log`、`notice.log`、`weird.log` 與 `x509.log`——呈現 `notice.log` 警示、偵測 `http.log` 異常（IP 字面值 `Host`、罕見 User-Agent、週期性 POST URI、明文 Basic 驗證），並將 `files.log` 的 MD5／SHA1／SHA256 檔案雜湊與提取檔雜湊一併納入 IOC 匯出。

### 進階 DNS 與 TLS 鑑識
- **DGA 偵測** — 基於夏農熵（Shannon Entropy）的網域生成演算法識別。
- **DNS 通道偵測** — 偵測高流量 / 異常的 DNS 酬載。
- **Fast Flux 偵測** — 辨識解析至快速變化 IP 位址的網域。
- **JA3/JA3S 指紋識別** — 比對 TLS 指紋與 90 筆以上已知惡意軟體特徵（Cobalt Strike、Trickbot、Emotet、QakBot 等）。
- **憑證分析** — 驗證憑證鏈；偵測自簽及過期憑證。

### C2 信標（Beaconing）偵測
- 統計演算法依據以下項目對流量評分：
  - **週期性** — 通訊間隔的規律性（CV + 熵值評分）。
  - **抖動（Jitter）** — 眾數間隔分析搭配 ±20% 容忍度，用於偵測隨機化的 C2。
  - **傳輸量** — 封包數量與酬載大小的一致性。
- **誤報抑制** — 多層懲罰機制，避免正常流量觸發警報：
  - 基礎設施允許清單（主要公用 DNS 解析器）
  - 協定感知（ICMP、NTP、mDNS、SSDP、IGMP 天生具有週期性）
  - 服務 Port 懲罰（HTTPS、IMAPS、Apple Push、MQTT、SIP）
  - 高流量大酬載過濾（串流/下載 vs. C2）

### 酬載提取（Carving）與 YARA 掃描
- 透過 `tshark` 提取 **HTTP 酬載**，自動計算 SHA256 雜湊。
- **YARA 規則設定** — 在 **Settings → Tools & YARA** 指定任何規則目錄（遞迴掃描）；零設定預設值為存在時的 `data/yara_rules/`。
- **安全儲存** — 每次執行專屬的隔離目錄，具備路徑穿越與符號連結防護。

### 誠實、以分析師為本的介面
- **集中式嚴重程度色彩系統** — 同一套色盤驅動所有判定徽章、圖表與狀態標籤，並附一行式圖例供校準。
- **誠實的供應商狀態** — OSINT 供應商狀態標籤區分正常 / 快取 / 速率受限 / 金鑰遭拒 / 無資料，而非籠統的錯誤訊息，並彙整所有查詢指標的狀態；**Settings → Threat intelligence** 可即時檢測每個已設定的供應商。
- **情境化空狀態** — 面板會區分「執行完畢且乾淨」與「階段被跳過/失敗」；絕不會出現無聲的空白。
- **人性化表格** — 標示 UTC 的時間戳記、進度條分數欄位、具名的圖表座標軸。
- **交叉篩選** — 地圖、協定圓餅圖與流量時間軸的統一鑽取；「排除私有 IP」在探索期間保持有效。
- **TopN 圖表** — 前幾名 IP、Port、協定、網域，附反向 DNS 主機名稱。
- **世界地圖** — 威脅等級著色、依傳輸量決定粗細的連線弧線、可設定的自家位置。

### OSINT 情資豐富化
整合領先的威脅情資供應商：
- **VirusTotal** — 檔案雜湊與 IP / 網域信譽。
- **AbuseIPDB** — 群眾回報的 IP 濫用報告。
- **GreyNoise** — 網際網路背景雜訊與掃描器識別。
- **OTX (AlienVault)** — 開放威脅交換脈衝與指標。
- **Shodan** — 面向網際網路的裝置詳情與開放 Port。
- **智慧快取** — SQLite 支援的快取，可設定 TTL 以節省 API 配額。
- **批次反向 DNS** — 對所有公開 IP 平行執行 rDNS 解析，搭配 7 天 SQLite 快取。
- **WHOIS 查詢** — 對任何列出的 IP 隨選查詢 WHOIS，可點選資料列或使用明確的下拉選單 + 按鈕。

### 案件管理系統
- 建立、追蹤與結案調查案件。
- 儲存 IOC（IP、網域、雜湊、JA3、URL），附帶嚴重程度與情境說明。
- 調查筆記、標籤分類與搜尋功能。

### 專業 PDF 匯出
- 多頁 PDF 報告，包含執行摘要、關鍵發現、技術分析與建議事項。
- **自我一致的章節登錄** — 章節編號與目錄由同一份登錄產生，因此永遠一致；LLM 撰寫的標題會降階至章節層級之下。
- **風險矩陣與 IOC 摘要** — 在 PDF 中以真正的表格呈現，而非散文。
- **內嵌儀表板圖表** — 協定分佈、流量大戶、流量時間軸、網路圖、世界地圖 — 直接嵌入 SVG，便於靜態交付。
- **具時區資訊的時間戳記**，外加可設定的 TLP 分級與分析師中繼資料。

### 匯出格式
- **CSV / JSON** — 匯出任何資料表，內建 CSV 注入防護。
- **STIX 2.0/2.1** — 以標準 STIX 格式匯出指標。
- **ATT&CK Navigator** — 匯出技術對應至 MITRE ATT&CK Navigator。
- **CEF (ArcSight)** — 從關聯、信標、DNS 與 IOC 產生可供 SIEM 攝取的事件。

---

## 整合 API

PCAP Hunter 隨附以 FastAPI 打造的 REST API，與正式 React 工作台並行運作，讓 SOAR 平台、SIEM 系統與自訂腳本能以程式方式提交 PCAP、輪詢工作進度、取得案件 / PDF 報告，並拉取 IOC 摘要（JSON / CSV / STIX 2.1）。它重複使用與 UI 相同的 10 階段管道、SQLite 案件資料庫與設定；資料庫支援的 API 金鑰（`phk_`）透過已驗證的管理端點管理（`POST /api/v1/admin/keys` 等），而 v3 工作台中的 **Settings → API access** 僅顯示唯讀狀態。無介面結果包含擷取品質指標與 ATT&CK 假設，IOC 摘要則包含相關技術 ID；上傳檔會在排入佇列前以串流方式驗證。提交失敗時會移除暫存檔與暫設案件。已排入佇列的工作若無法儲存證據，會回報 `evidence_persistence_failed`。

```bash
make run-api  # 本機開發，使用 :8000，在工作行程內解析擷取檔
make smoke-api   # 對本地 API 執行端對端冒煙測試
```

> 端點參考、認證、curl 範例與 SIEM 整合指南：
> **[docs/API.md](../API.md)**（英文）與 **[整合 API 說明（繁體中文）](api/README.md)**

---

## 系統架構

```
app/
├── agents/          # 案件範圍代理程式路由、本機 stdio MCP 轉接器、受信任啟動器、佇列暫存
├── analysis/        # 關聯引擎、流量分析、敘事產生、擷取可視性
├── api/             # FastAPI 整合 API（REST 端點、認證、金鑰管理、自動清理）
│   ├── routers/     # health、pcaps、jobs、cases、iocs、admin
│   ├── key_auth.py  # 資料庫 + 環境變數認證流程
│   ├── key_repository.py  # SQLite API 金鑰儲存
│   ├── rate_limiter.py    # 逐金鑰滑動視窗速率限制
│   └── queue.py     # 舊版 API 工作程序模組的相容匯入路徑
├── contracts/       # 版本化持久化資料格式、分析 / TLS / UI Pydantic 傳輸合約
├── database/        # SQLite 連線輔助工具、user_version 結構遷移及各專用儲存層
├── detectors/       # 偵測項目登錄與分析設定檔
├── llm/             # LLM 用戶端、多供應商分派（providers.py）、訂閱 CLI / 輔助橋接程式
├── pipeline/        # 10 階段分析管道
│   ├── runner.py    # 無介面協調器（平行階段、每次執行專屬目錄、工作期限）
│   ├── beacon.py    # C2 信標偵測（流量層 + 連線層）
│   ├── carve.py     # HTTP 酬載提取（數量上限、SHA256 去重、封裝 .carved.gz）
│   ├── dns_analysis.py  # DGA、通道偵測、Fast Flux
│   ├── geoip.py     # GeoIP 解析
│   ├── ja3.py       # JA3/JA3S 指紋識別與持久化工作階段證據
│   ├── batch.py     # 多 PCAP 批次處理與關聯
│   ├── osint.py     # OSINT 供應商查詢（平行、有限重試與斷路器）
│   ├── osint_cache.py   # SQLite OSINT 快取層
│   ├── rdns_cache.py    # SQLite 反向 DNS 快取層（前 N 名上限與逾時斷路器）
│   ├── tls_certs.py # 憑證驗證
│   └── yara_scan.py # YARA 規則掃描（具時間預算上限）
├── reports/         # PDF 報告產生（WeasyPrint + SVG 圖表、charts.py 與 colors.py）
├── security/        # 網路對外連線政策、解析器環境與 rlimit 隔離、OPSEC 強化與資料清理
├── services/        # 共用工作服務、擷取解析隔離、分析儲存、設定、路徑與封包溯源
├── threat_intel/    # MITRE ATT&CK 對應
├── web/             # 正式 FastAPI UI 服務、選用啟動 token、React 靜態檔案
├── ui/              # 選用舊版 Streamlit 介面（`pip install -e '.[legacy]'`）
├── utils/           # 匯出、GeoIP、設定、執行檔探索、資料保留、CEF、STIX
├── cli.py           # 封裝的 `pcap-hunter` CLI 進入點
├── config.py        # 應用程式預設值
└── main.py          # 選用舊版 Streamlit 進入點（`make run`）

web/
├── src/             # React 19 工作台、連動篩選、地圖、隱私模式、自動產生的 .d.ts 型別檔
├── worker/          # 前端 worker 進入點
└── vite.config.mjs  # 正式前端建置設定
```

### 分析管道（10 個階段）

1. **封包計數** — 優先使用 Capinfos，必要時改用 TShark
2. **封包解析** — 深度檢測最多 200,000 個封包（可設定）
3. **Zeek 處理** — 自動執行 Zeek 並解析 log
4. **DNS 分析** — DGA、通道偵測、Fast Flux、NXDOMAIN、查詢頻率
5. **TLS 憑證分析** — 憑證鏈驗證、自簽 / 過期偵測
6. **信標偵測排名** — 時序模式分析以偵測 C2
7. **HTTP 酬載提取** — 酬載提取並計算 SHA256 雜湊
8. **YARA 掃描** — 基於規則的檔案掃描
9. **OSINT 豐富化** — 多供應商信譽查詢
10. **LLM 報告產生** — AI 驅動的威脅綜整

階段 2–3（TShark 欄位解析、Zeek）平行執行。兩者完成後，DNS、TLS、信標偵測與酬載提取可同時執行。TLS 優先使用 Zeek 憑證資料；資料不足而需深入擷取且同時啟用 HTTP 酬載提取時，兩個階段共用一次 TShark 擷取檔讀取。各擷取檔有獨立暫存空間，隔離解析會匯回有限的 Zeek 樣本、JA3／JA3S 證據與封裝後的提取檔。

---

## 安裝

### 方案 A — Docker（建議）

這是標準的建置與驗證路徑。映像檔已內建 tshark、zeek、WeasyPrint 函式庫與所有 Python 執行階段相依套件——主機上只需要安裝 Docker。

**想略過在本機編譯 Zeek 與 TShark？** 可直接從 GHCR 拉取已簽署的多架構（`linux/amd64` + `linux/arm64`）發佈映像檔，附帶 SLSA 來源證明與 CycloneDX SBOM 認證：請見 **[預先建置映像檔安裝指南](install-prebuilt-image.md)**。

若要從原始碼自行建置並執行：

```bash
git clone https://github.com/ninedter/pcap-hunter.git
cd pcap-hunter
make docker-up        # 建置 + 啟動 v3 工作台 → http://localhost:8501
make docker-verify    # 在映像檔內執行格式檢查 + lint + 完整測試套件
make docker-down      # 停止 compose 服務
```

Compose 注意事項：

- `./data` 會掛載進容器，因此 PCAP、提取檔與案件資料庫都存放在主機上。YARA 規則請放在 `./data/yara_rules`；可設定 `PCAP_HUNTER_DATA_BIND` 改用其他主機資料目錄。
- **Linux 綁定掛載擁有者權限：** 容器以非特權身分 `uid 1000`（`gid 1000`）執行。在 Linux 主機上，啟動 Compose 之前，`./data`（或 `PCAP_HUNTER_DATA_BIND` 指定的目錄）必須已存在且可由 `uid 1000` 寫入。若您的主機 UID 不是 `1000`，請以提權方式變更擁有者（例如 `mkdir -p ./data && sudo chown -R 1000:1000 ./data`），或對該綁定路徑授予 `uid 1000` 等效寫入權限。
- **Docker socket 群組（`DOCKER_GID`）：** 工作服務與代理程式啟動器會加入 Docker socket 的群組。未設定 `DOCKER_GID` 時，Compose 會拒絕啟動，不會改用 root 群組。`make docker-up` 會透過映像檔自動查詢群組，不需額外設定。`make docker-down` 不會啟動容器，因此不需要群組，也不需要映像檔。若要自行執行 `docker compose`，請先匯出此變數：Docker Desktop 設為 `0`；Linux 上的 Docker Engine 請執行 `export DOCKER_GID="$(stat -c '%g' /var/run/docker.sock)"`。也可以寫入 `docker-compose.yml` 旁的 `.env` 檔案。
- 工作台（`POST /api/ui/uploads`）與整合 API 上傳端點（`POST /api/v1/pcaps`）會將 multipart 上傳請求區塊**直接**串流寫入預設目錄 `./data/api_uploads`（Compose 容器內為 `/app/data/api_uploads`）。若要改用其他目錄，請參考[自訂 Compose 上傳目錄的範例](#自訂-compose-上傳目錄)。限案件範圍的代理程式擷取提交端點（`POST /api/v1/agent/captures`）先由 Starlette 解析 multipart 請求。較小的檔案暫存在記憶體，較大的檔案寫到 `TMPDIR`（Compose 容器內為 `/app/upload-tmp`）。複製到上傳目錄時，檔案大小上限為 `PCAP_HUNTER_API_MAX_PCAP_BYTES` 與 100 MiB 中較小的值，先前的暫存檔仍可能超過此上限。請在 `pcap-hunter-upload-tmp` 為代理程式上傳與工具預留暫存空間。若容量上限、Magic Bytes 驗證或排程失敗，該批次已建立的檔案會一併清除。工作台預設每檔上限為 2 GiB，每批上限為 5 GiB、50 個檔案。
- Compose 設定 `PCAP_HUNTER_PRESERVE_SAVED_DATA=1`，可防止整合 API 每小時清理時刪除到期的已儲存案件。分析中繼資料、Zeek 顯示樣本、JA3／JA3S、關聯結果、時間軸與 IOC 均存於 SQLite。隔離解析工作結束時會丟棄暫存的完整 Zeek 記錄；原始擷取檔與提取檔依各自期限清理。[資料管理](#資料管理)
- 在 UI 中儲存的 API 金鑰會保存在 `pcap-hunter-home` volume，並以獨立的 `pcap-hunter-config-keys` volume 中的隨機金鑰加密。升級後首次啟動時，程式會複製原本位於 home volume 的金鑰、確認可解密已儲存的憑證，再移除舊副本。compose 檔仍固定 `hostname:`，以支援更舊版本的主機名稱衍生金鑰轉換。備份或還原前，請先暫停提交。請讓 API 中介服務（`pcap-hunter-api`）與代理程式啟動器（`pcap-hunter-agent-worker`）繼續執行，直到所有佇列中及執行中的代理工作都進入 `done`、`failed` 或 `cancelled` 狀態。API 中介服務會將成功的結果儲存至 SQLite。可使用對該案件具備 `jobs:read` 權限的代理程式金鑰，透過 `GET /api/v1/agent/jobs/{job_id}` 查詢狀態。接著停止 UI、API、代理程式啟動器及其他會寫入資料的程序，並讓 `pcap-hunter-jobs` 完成執行中的工作後停止。請一併備份兩個具名 volume，以及資料掛載目錄（預設為 `./data`）中的資料庫和擷取檔。重新啟動服務前請先還原完整備份，讓已儲存的憑證能以對應的金鑰解密。
- 主機上執行的 LM Studio 從容器內即可連線——`LM_BASE_URL` 預設為 `http://host.docker.internal:1234/v1`。
- 訂閱模式會連線到主機上的輔助程式 `http://host.docker.internal:28765`，請以 `make subscription-bridge` 啟動。請見 [LLM 訂閱模式](#llm-訂閱模式)。
- 第二個 compose 服務（`pcap-hunter-api`）使用同一個映像檔，在 8000 連接埠提供整合 API。

#### 自訂 Compose 上傳目錄

請使用 Compose 覆寫檔，為 UI 和 API 設定相同的容器絕對路徑。只在 shell 匯出變數或寫入 `.env` 時，原始 Compose 設定仍會使用預設目錄。API 會清理此目錄中的逾期檔案，工作服務則會依每筆工作紀錄中的絕對路徑讀取擷取檔。

將以下內容儲存為 `compose.uploads.yml`，放在 `docker-compose.yml` 旁。此範例使用 UI、API 和工作服務共用的 `/app/data` 綁定掛載。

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

後續執行 Compose 指令時，請一併指定這兩個檔案。若選擇 `/app/data` 以外的目錄，請在 `pcap-hunter-ui`、`pcap-hunter-api` 和 `pcap-hunter-jobs` 掛載相同的資料目錄，並使用相同的容器路徑。請授予 UID 1000 上傳目錄的寫入權限，為擷取檔預留足夠空間，並在備份資料時納入另外掛載的上傳目錄。

### 方案 B — 獨立安裝（主機開發與選用舊版 Streamlit 介面）

> **這不是正式環境執行 v3 工作台的支援路徑。** **Docker（方案 A）**——或[預先建置的 GHCR 映像檔](install-prebuilt-image.md)——才是執行視覺導覽中 React 工作台的支援方式。需要在主機上執行工作台的開發者可使用 `make run-web`（除了本節的安裝之外還需要 Node.js/npm；請見 [Make 目標](#make-目標)）。
>
> **Streamlit 為選用舊版套件組：** 舊版 Streamlit 介面（`make run`、`app/main.py` + `app/ui/`）不在 `requirements-runtime.txt` 與正式 Docker 映像檔中（定義於 `requirements-legacy.txt`）。核心 PDF 與圖表產生已獨立於 `app/reports/`（`charts.py` 與 `colors.py`），不需依賴 Streamlit。若已安裝所需的系統套件，且只需要執行階段的 Python 套件，可執行 `python3 -m pip install -r requirements-runtime.txt`。需要 `make run` 時，可安裝 `legacy` 套件組（`pip install -e '.[legacy]'`）。未使用的執行階段套件（`matplotlib`、`pyshark`、`scapy`）亦已自執行階段相依套件中移除——封包解析直接呼叫 `tshark`。
>
> **Python：** 支援且經過測試的版本是 3.13——Docker 映像檔、CI 與含雜湊的 `requirements*.lock` 鎖定檔都以它為目標。完整的開發安裝程式依 `requirements.txt` 中未鎖定的版本範圍安裝，包含執行階段、開發與舊版介面所需的套件。

所有安裝邏輯都集中在單一跨平台腳本（`scripts/install.py`），它會偵測你的作業系統與套件管理器、安裝系統執行檔與 Python 套件，最後驗證一切就緒。

```bash
git clone https://github.com/ninedter/pcap-hunter.git
cd pcap-hunter
python3 scripts/install.py
make run              # 舊版 Streamlit 介面 → http://localhost:8501
```

各平台安裝內容：

| 平台 | 套件管理器 | 系統套件 |
|------|-----------|----------|
| macOS | `brew` | `wireshark`（tshark + capinfos）、`zeek`、`yara`，以及 WeasyPrint PDF 匯出所需的 `pango` + `glib` + `cairo` |
| Linux | `apt-get` | `tshark`、`zeek`、`yara`、`libpcap0.8`，以及 WeasyPrint 執行階段函式庫（`libpango-1.0-0`、`libpangocairo-1.0-0`、`libpangoft2-1.0-0`、`libharfbuzz0b`、`libcairo2`、`libgdk-pixbuf-2.0-0`、`shared-mime-info`、`fonts-dejavu-core`）；非 apt 發行版會提供手動安裝提示（dnf/pacman） |
| Windows | `winget` → `choco` → `scoop` | Wireshark（winget/choco/scoop）、YARA（choco/scoop）；Zeek 沒有原生 Windows 版本——安裝程式會引導你改用 WSL2 或 Docker |

接著它會以 pip 安裝 `requirements.txt`，並執行相依性檢查。

PDF 報告直接嵌入 SVG 向量圖表，並使用 WeasyPrint 離線轉譯。

必要的 Python 執行階段套件會逐一驗證（pandas、numpy、openai、anthropic、requests、cryptography、plotly、markdown、jinja2、fastapi、uvicorn）；`streamlit`（僅在執行選用 `legacy` 套件組／`make run` 介面時需要）、`weasyprint` 與 `yara-python` 列為選用——缺少時應用程式會優雅降級。

偏好平台慣用的工作流程？以下包裝指令全都委派給同一個 `install.py`：

| 平台 | 指令 |
|------|------|
| macOS / Linux | `make install` |
| Windows（PowerShell） | `.\scripts\install.ps1`（先安裝好 Python，再委派執行） |
| 任何平台 | `python3 scripts/install.py` |

### 安裝程式參數

```
python3 scripts/install.py              # 完整安裝 + 驗證
python3 scripts/install.py --check-only # 僅執行相依性檢查
python3 scripts/install.py --skip-system # 僅安裝 Python 套件
python3 scripts/install.py --skip-python # 僅安裝系統執行檔
python3 scripts/install.py --dry-run    # 預覽指令而不執行
python3 scripts/install.py --yes        # 非互動模式（自動確認）
```

### Windows 注意事項

**Zeek 沒有原生 Windows 版本。** 原生 Windows 安裝可執行 tshark 管道，但會跳過 Zeek 協定分析階段。若要在 Windows 上執行完整管道，請使用：

- **Docker**（最簡單）— `make docker-up`，或在 Docker Desktop 設定 `DOCKER_GID=0` 後執行 `docker compose up --build`
- **WSL2** — `wsl --install -d Ubuntu`，然後在 Ubuntu 內執行 `python3 scripts/install.py`

### 驗證安裝

```bash
make doctor                              # macOS / Linux
python3 scripts/install.py --check-only  # 任何作業系統（含 Windows）
```

應用程式啟動時也會執行此檢查，若缺少任何必要的執行檔，每個頁面頂端都會顯示紅色警示橫幅——你永遠不會遇到無聲的空白儀表板。

---

## 快速開始

```bash
make docker-up   # 以 Docker 執行 v3 工作台（支援的方式）→ http://localhost:8501
```

在瀏覽器中開啟 `http://localhost:8501`。Docker 是執行本文件所述 v3 工作台的支援方式。

在共用主機或跳板主機上，可在 `pcap-hunter-ui` 服務啟用選用的 UI 啟動 token：取消 `docker-compose.yml` 中的 `PCAP_HUNTER_UI_AUTH: token` 註解（或將 `PCAP_HUNTER_UI_TOKEN` 設為自選金鑰），再執行 `docker compose up -d pcap-hunter-ui` **重建**容器（請勿使用 `docker compose restart`，它會保留舊的環境變數）。啟動日誌會印出 `http://localhost:8501/?token=...` 啟動網址（使用 `PCAP_HUNTER_UI_TOKEN` 時開啟 `/?token=<自選金鑰>`）；請透過本機連接埠轉送開啟。網址中的 token 會交換成 `HttpOnly`、`SameSite=Strict` 的瀏覽器 Cookie 並從網址列移除，此後 `/api/ui/*` 請求皆須附帶該 Cookie。交換 Cookie 並**不會**消耗該 token——只要該金鑰仍有效，啟動網址皆可**重複使用**，請妥善保管。使用 `PCAP_HUNTER_UI_AUTH=token` 時，每次重啟或重建 `pcap-hunter-ui` 都會輪替新的隨機啟動 token；使用 `PCAP_HUNTER_UI_TOKEN` 時則維持固定，直到修改環境變數並以 `docker compose up -d pcap-hunter-ui` 重建容器（不論何種方式，工作階段 Cookie 金鑰都會在每次 UI 重啟時輪替）。本機回環 Docker 快速開始預設不啟用。

啟用權杖模式後，瀏覽器會將工作階段 Cookie 傳送給同一主機名稱下不同連接埠的服務。請只在工作台的主機名稱上執行受信任的服務。若也需要執行不受信任的網頁服務，請為工作台保留專用的主機名稱。

以下指令適用於本機開發，以及選用的舊版介面。

```bash
make run      # 在沒有 Docker socket 的主機啟動舊版 Streamlit（先執行 python3 scripts/install.py）
make run-web  # 本機開發，在工作行程內解析擷取檔（需 Node.js/npm）
```

---

## 使用指南

1. **上傳** — 在 **Analyze → Upload & configure** 拖放一個或多個 `.pcap` / `.pcapng` 檔案，或加入允許的容器路徑。多個檔案會自動啟用批次關聯分析。
2. **設定** — 在 **Settings** 選擇 LLM 供應商、自家位置、OSINT 供應商、YARA 規則、管道階段、API 存取與資料保留原則。
3. **分析** — 確認執行設定後，點擊 **Analyze capture**。
4. **監看** — 在 **Analyze → Run queue** 查看背景行程的執行狀態：封包計數 > 解析 + Zeek（平行）> DNS / TLS / 信標偵測 / 酬載提取（同時執行）> YARA > OSINT > LLM 報告。重新載入頁面不會丟失工作。
5. **審閱** — 從 Dashboard 與 Findings 前往 Evidence、Traffic、MITRE ATT&CK、Threat intelligence、Raw data、Reports 與 Cases。
6. **匯出** — 下載 CSV/JSON 資料、PDF 報告、STIX 套件、ATT&CK Navigator 圖層或 CEF syslog 事件。

### 執行工作服務

Compose 的工作台與整合 API 都以 `PCAP_HUNTER_JOBS_MODE=external` 將工作排入同一個 SQLite 佇列，由 `pcap-hunter-jobs` 執行。獨立執行的 UI 或 API 預設內嵌工作服務。若在主機上分開執行 UI 與 API，可將兩者設為 `external`，再從同一份程式碼執行 `PCAP_HUNTER_JOBS_MODE=external make run-jobs`。三個程序需共用案件資料庫、擷取檔路徑及對外連線政策。

預設 `PCAP_HUNTER_CAPTURE_EXECUTION=container`，每個工作台或整合 API 擷取分析（含工作台的路徑提交）各自使用一個停用網路的暫用 Docker 容器。Compose 的 `pcap-hunter-jobs` 與獨立的代理程式啟動器掛載 Docker socket；UI、API 和解析容器無法存取 socket。工作服務以磁碟型 `pcap-hunter-job-input-staging` volume 暫存每個擷取檔的一份快照，並以有容量上限的 `pcap-hunter-job-staging` tmpfs volume 暫存解析結果。Compose 需要 `DOCKER_GID`（Docker socket 的群組 ID）；`make docker-up` 會自動設定（請見上方的 Compose 注意事項）。Docker Engine 須支援 API 1.47 以上及預設 seccomp 設定。

在主機上開發時，`make run-web`、`make run-jobs`、`make run-api` 與 `make run-api-dev` 會明確設定 `PCAP_HUNTER_CAPTURE_EXECUTION=in-process`。直接啟動時，請在工作服務或內嵌工作服務的伺服器設定此變數。只有在 macOS 或 Windows 原生執行的 Python 行程，才能在有 Docker socket 的情況下啟用此模式。在 Linux（包括 Docker 和 Podman 容器）上，若已設定或可偵測到 Docker socket，工作服務會在啟動時及每次執行解析指令前封鎖行程內解析。Linux 開發者可使用預設的容器模式，或在無法存取 Docker socket 的環境中使用行程內模式。工作服務會在啟動時及執行每筆行程內擷取分析時記錄警告。隔離解析啟動失敗時，工作會失敗並保留錯誤狀態。

分析的 `capture_metrics.egress.capture_execution` 會記錄執行模式。行程內解析會將 `capture_metrics.egress.isolation` 記為 `none`，並顯示在 **Reports → Network egress**。隔離工作也會記錄擷取快照的 SHA-256 與位元組數。達到時間上限時，系統會停止解析容器，可從通過驗證的檢查點復原部分證據。

在無 Docker socket 的環境，以 `pip install -e .` 安裝後可執行 `pcap-hunter analyze <capture.pcap>`，離線分析並將 JSON 輸出至標準輸出。部署與暫存路徑的細節請參閱[英文工作服務說明](../../README.md#running-the-jobs-service)。

### 檢視與重新整理報告

開啟 **Reports → Full report** 可在工作台內閱讀與 PDF 相同的報告，旁邊即可 **Download PDF**。開啟 **Reports → AI threat report** 可檢視已保存的威脅敘事、證據涵蓋率摘要與對外連線收據。**Refresh** 會從後端重新載入已保存的狀態——並**不會**啟動新的 LLM 工作。若要改用不同的 LLM 供應商、模型、報告語言或對外連線政策產生報告，請先在 **Settings → LLM & reports** 更新並儲存設定，再提交新的分析工作。即使不使用 LLM，確定性證據、PDF 與結構化匯出依然可用。

WHOIS／RDAP 查詢、舊版介面的情資供應商測試、模型清單與訂閱檢查會使用已儲存的對外連線政策。未儲存時依序採用 `PCAP_HUNTER_EGRESS_POLICY` 與 **Offline**。**Intel only** 允許 WHOIS／RDAP 查詢、情資供應商測試及本機模型探測。雲端模型探測與訂閱檢查需要 **Full**。

### 資料管理

**Settings → Data & retention** 會顯示保留中的案件、分析與 IOC 筆數以及資料保留狀態；瀏覽器工作台刻意不提供破壞性刪除操作。若需主動刪除案件，請使用整合 API 上需驗證的 `DELETE /api/v1/cases/{case_id}` 端點（需具備 `full` 權限的金鑰）。

整合 API（`pcap-hunter-api`）每小時清理過期資料。已儲存案件預設永久保留（`PCAP_HUNTER_CASE_TTL_DAYS=0`），原始擷取檔預設保留 7 天（`PCAP_HUNTER_CAPTURE_TTL_DAYS=7`），提取檔預設保留 30 天（`PCAP_HUNTER_CARVED_TTL_DAYS=30`）。各數值設為 `0` 可永久保留該類資料。舊變數 `PCAP_HUNTER_API_PCAP_TTL_DAYS` 與 `PCAP_HUNTER_API_ARTIFACT_TTL_DAYS` 仍可作為備援。快取 PDF 與已完成工作預設保留 30 天。

`PCAP_HUNTER_PRESERVE_SAVED_DATA=1` 只保護 SQLite 中的已儲存案件。隔離工作結束時會丟棄其完整 Zeek 記錄；使用行程內模式時，下一次執行 Zeek 會清除超過 7 天的本機 Zeek 目錄。下次提取時也會清理符合期限的提取目錄，請在 `pcap-hunter-api` 與 `pcap-hunter-jobs` 設定相同的提取檔期限。僅啟動 UI 與工作服務時，原始上傳檔、快取 PDF 與已完成工作沒有每小時清理排程。

---

## 設定

- 預設值位於 `app/config.py`（門檻值、路徑、URL）
- 持久化設定位於 `~/.pcap_hunter_config.json`（由 `ConfigManager` 管理）
- API 金鑰以隨機金鑰檔加密儲存；可設定 `PCAP_HUNTER_CONFIG_KEY_FILE` 將金鑰移出設定目錄，並一起備份設定與金鑰
- 環境變數覆寫：`OTX_KEY`、`VT_KEY`、`SHODAN_KEY` 等
- LLM 預設值：LM Studio 位於 `http://localhost:1234/v1`
- YARA 規則：目錄留空時，若 `data/yara_rules/` 存在則自動使用
- v3 設定 API 會以 HTTP 422 拒絕 `cfg_zeek_bin` 與 `cfg_tshark_bin`；解析器由執行環境自行尋找。舊版 Streamlit 介面仍支援這兩項本機路徑設定。

### 網路對外連線政策與解析器邊界

新的分析工作預設採用 **Offline（離線）** 政策。執行設定與 Settings 另提供 **Intel only（僅限情資）**（允許 rDNS 與 OSINT）與 **Full（完整）**（一併允許雲端 AI）。離線政策仍允許連線至本機 LLM 端點。已保存的分析會記錄實際生效的對外連線政策與對外請求計數。

擷取分析使用 `tshark -n` 與 `ZEEK_DNS_FAKE=1` 停用解析器的名稱查詢，並限制子行程的環境變數和資源。隔離分析容器一律停用網路。政策允許的 PTR、OSINT 與 LLM 請求由受信任的工作服務負責。代理程式透過獨立的離線啟動器解析擷取檔，無 OSINT 或 LLM 階段。[執行工作服務](#執行工作服務)

### LLM 訂閱模式

產生 Anthropic 報告時，可以使用自己的 Claude 訂閱。請先在主機上安裝 Claude Code 並登入。在 **Settings → LLM & reports** 選擇 **Anthropic**，將 **Authentication** 設為 **Subscription**，選填模型（如 `opus`、`sonnet` 或 `fable`，留空則使用 CLI 預設值），再按 **Check subscription**。

Codex 0.174.0 即使停用清單中的所有功能，指令執行功能 `unified_exec` 仍會啟用。在確認 Codex 可停用所有工具前，無法透過 Codex 訂閱產生報告。即使已登入 ChatGPT 訂閱帳號，狀態檢查仍會回傳 `ready: false`。

pcap-hunter 不會讀取或儲存訂閱憑證；CLI 使用它自己的登入狀態（已匯出的 `CLAUDE_CODE_OAUTH_TOKEN` 會原封不動地傳給 CLI）。以 API 金鑰或 Console／雲端供應商登入的 CLI 會被拒絕，因此訂閱模式絕不會向 API 帳戶計費。在無頭（headless）主機上，請執行 `claude setup-token`，並在啟動輔助程式的 shell 中匯出它所設定的 `CLAUDE_CODE_OAUTH_TOKEN`。

- **Docker：** 在主機上執行 `make subscription-bridge`。它會在 `127.0.0.1:28765` 啟動一個小型輔助程式，代替容器執行 CLI；容器預設透過 `http://host.docker.internal:28765` 連線。
- **獨立安裝：** 不需要輔助程式，CLI 直接在本機執行。
- **Linux 的 Docker：** 只有當輔助程式監聽 Docker 橋接網路位址時，`host.docker.internal` 才連得到它：`make subscription-bridge ARGS="--host 172.17.0.1"`。這會將輔助程式綁定到 Docker 橋接網路位址，而非 loopback；仍需要 Bearer token。
- **資料目錄已搬移：** 若 `PCAP_HUNTER_DATA_BIND` 移動了資料目錄，請以 `make subscription-bridge ARGS="--token-file <資料目錄>/.subscription-bridge-token"` 啟動輔助程式。

安全模型：

- 訂閱模式只使用已確認可停用所有工具的 CLI。Claude Code 以 `--tools ""` 清空工具清單，僅採用明確指定的 MCP 設定，並停用帳號連接器。使用 Docker 時，請一併更新並重新啟動主機上的訂閱輔助程式。
- 每次執行都在空的暫存目錄中進行，並移除 `ANTHROPIC_API_KEY`、`OPENAI_API_KEY` 等 API 金鑰環境變數，確保使用的是訂閱。
- 輔助程式需要 Bearer token，存放於 `data/.subscription-bridge-token`（自動建立，權限為 `0600`）。任何帶有 `Origin` 標頭的請求都會被拒絕，因此瀏覽器中的網頁無法呼叫它。

環境變數：

- `PCAP_HUNTER_SUBSCRIPTION_BRIDGE_URL`：Compose 預設為 `http://host.docker.internal:28765`；留空或未設定時，則在本機直接執行 CLI，不需要輔助程式。
- `PCAP_HUNTER_SUBSCRIPTION_BRIDGE_TOKEN` 與 `PCAP_HUNTER_SUBSCRIPTION_BRIDGE_TOKEN_FILE`：覆寫 token。
- `PCAP_HUNTER_CLAUDE_BIN` 與 `PCAP_HUNTER_CODEX_BIN`：覆寫 CLI 路徑。

使用前請留意各供應商的條款：

- Anthropic 不允許第三方應用程式提供 Claude.ai 登入，但並不禁止個人以自己的訂閱登入未經修改的 Claude Code（[法律與合規](https://code.claude.com/docs/en/legal-and-compliance)）。
- OpenAI 建議自動化作業使用 API 金鑰（[Codex 驗證](https://developers.openai.com/codex/auth)）。
- 本專案刻意不支援 Gemini：Google 的 Gemini CLI 條款禁止第三方使用其登入（[條款](https://github.com/google-gemini/gemini-cli/blob/main/docs/resources/tos-privacy.md)）。

### 主要門檻值

| 設定項 | 預設值 | 用途 |
|--------|--------|------|
| DGA 熵值 | 4.0 位元 | DGA 偵測的夏農熵門檻 |
| Fast Flux | 10 個以上 IP | 每個網域的最少相異 IP 數 |
| 流量不對稱 | 10:1 且 ≥1 MB | 資料外洩候選門檻 |
| C2 常見連接埠 | 4444、5555、6666、7777、8888、9999、1337、31337 | 連接埠異常比對清單 |
| TShark 欄位解析上限 | 200,000 個封包 | 深度解析上限 |
| 流量取樣上限 | 每條流量 5,000 筆 | 取樣的時間戳記/封包長度（真實總計維持精確） |
| 提取檔執行目錄保留 | 30 天 | `data/carved/` 的逾期目錄於下次提取時清除；`PCAP_HUNTER_CARVED_TTL_DAYS` 可覆寫舊版 `PCAP_HUNTER_API_ARTIFACT_TTL_DAYS`（`0` 為永久保留） |
| 主機 Zeek 執行目錄保留 | 7 天 | 下次以行程內模式執行 Zeek 時清除逾期目錄。隔離工作結束時會丟棄完整記錄。 |
| 子行程逾時 | zeek 600 秒；計數 120 秒；酬載提取 / TLS 萃取 300 秒 | 外部工具呼叫皆有逾時上限 |

---

## 開發

### 提交前檢查 — `make verify`

```bash
make verify     # 格式檢查 + lint + 完整測試套件
```

提交前的檢查包含 Ruff 格式與程式碼檢查、涵蓋 `app/pipeline` 與 `app/api` 指定範圍的 mypy，以及覆蓋率下限為 66% 的完整 Python 測試。前端原始碼位於 `web/`。合併所需的 CI 檢查整合 `quick`（程式碼品質、型別、鎖定檔、文件與前端）及 `python-fast`（Python 與 API 規格）。其他原生 amd64、arm64 工作各自執行容器驗證與掃描。涉及建置的驗證請使用 `make docker-verify`，它會建置並執行 Dockerfile 的 `test` 階段。

### 容器安全維護

執行階段使用公開 Wolfi 套件庫的已簽署套件。Debian 只用於隔離的 Node 建置階段，這些作業系統不會被複製進執行階段。TShark 5.0.0 與 Zeek 9.0.1 LTS 是從以校驗碼固定的上游原始碼編譯而成。原生元件的版本、原始碼網址與雜湊記錄在 [`docker/native-components.json`](../../docker/native-components.json)。

映像檔建置時會以 `docker/verify_runtime.py` 檢查 TShark 是否連結至已修補的系統 XML 函式庫、元件最低版本，以及已移除的套件家族。執行階段的 Python／測試／建置相依套件各有獨立的雜湊鎖定檔。編譯器與測試相依套件不會進入執行階段。

CI 會掃描解析後的執行階段，並保留完整掃描結果、SBOM 與原生元件清單。所有 HIGH 與 CRITICAL 的比對結果（包含尚無修補的項目）都會讓各原生平台的檢查失敗，並阻止發行映像檔發布。合併 PR 所需的 `test` 檢查只取決於 `quick` 與 `python-fast`。Wolfi 是滾動式更新的容器發行版，因此每次發佈前都要重新建置並重新掃描。掃描通過只代表涵蓋其資料來源中的已知公告，不代表不存在任何漏洞。第一次原生建置可能需要數十分鐘；BuildKit 會在建置中斷後保留 Zeek 的目的檔。本機 Docker 操作說明與代理程式的信任邊界請見[代理程式操作說明](AGENT_USAGE.md)。工作服務與代理程式啟動器透過 Docker socket 管理隔離容器；即使以唯讀方式掛載，仍具有 Docker 管理權限。解析容器共用主機核心。

### Make 目標

| 目標 | 功能 |
|------|------|
| `make install` | 完整安裝（系統 + Python）+ 驗證 |
| `make install-system` / `make install-python` | 僅系統執行檔 / 僅 Python 套件 |
| `make check-deps` / `make doctor` | 驗證所有相依套件已就緒 |
| `make run` | 啟動**舊版 Streamlit** 介面（先檢查相依套件） |
| `make web-build` | 執行 `npm ci` + `npm run build:web`，再將 `web/dist/client/` 複製到 `app/web/static/`（與 Dockerfile 的做法相同） |
| `make run-web` | 先執行 `web-build`，再以 `uvicorn app.web.app:create_app --factory` 在 `127.0.0.1:8501` 提供 v3 工作台（開發用） |
| `make test` | 執行測試套件並產生覆蓋率報告 |
| `make test-pdf` | 聚焦 PDF + 圖表的測試套件 |
| `make verify` | 提交前檢查：格式 + lint + 完整測試 |
| `make lint` / `make format` | Ruff 與指定範圍的 mypy 檢查 / Ruff 格式化 |
| `make clean` | 清除快取 |
| `make docker-build` | 建置執行階段映像檔（`pcap-hunter:latest`） |
| `make docker-up` | 建置 + 啟動 v3 工作台容器於 :8501（支援的方式） |
| `make docker-down` | 停止 compose 服務 |
| `make docker-verify` | 在映像檔內執行格式 + lint + 完整測試 |
| `make run-api` / `make run-api-dev` | 啟動整合 API 於 :8000（dev 模式加上 --reload） |
| `make run-jobs` | 啟動外部共用工作服務 |
| `make smoke-api` | 對本地 API 執行端對端冒煙測試 |
| `make subscription-bridge` | 執行主機端輔助程式，讓 Docker 工作台可使用你已登入的 Claude Code 訂閱 |
| `make lock` | 以 `uv` 重新編譯三個含雜湊的鎖定檔 |
| `make lock-check` | 在暫存副本中重新編譯，只要有差異就失敗 |
| `make fix-permissions` | 授予 macOS BPF 擷取權限 |

### 相依套件鎖定檔

容器建置只會從三個含雜湊的鎖定檔安裝套件，這些鎖定檔由 [`uv`](https://docs.astral.sh/uv/) 針對 Python 3.13 編譯：

| 鎖定檔 | 編譯來源 | 使用者 |
|--------|----------|--------|
| `requirements.lock` | `requirements-runtime.txt` | 執行階段映像檔 |
| `requirements-test.lock` | `requirements-runtime.txt` + `requirements-dev.txt` + `requirements-legacy.txt` | 測試映像檔、CI 快速檢查（Ruff） |
| `requirements-build.lock` | `requirements-build.txt` | 建置工具與 CI 鎖定檔檢查所用的雜湊固定版 uv |

```bash
make lock         # 修改 requirements-*.txt 的版本範圍後：重新編譯三個鎖定檔
make lock-check   # 已提交的鎖定檔與重新編譯的結果不同時，以結束碼 1 結束
```

兩者都需要 `PATH` 中有 `uv`。只要輸入的版本範圍仍然允許，`uv` 會保留鎖定檔中既有的版本，因此 `make lock` 產生的差異最小；若要刻意更新某個套件，請執行鎖定檔標頭中的指令並加上 `--upgrade-package <name>`。修改鎖定檔屬於涉及建置的變更，請以 `make docker-verify` 驗證。`make lock-check` 只在 `tmp/lock-check/`（已被 git 忽略）中作業，不會動到已提交的檔案。

### 重新產生文件截圖

目前 README 的視覺導覽畫面取自真實的 Docker React 工作台，並明確啟用文件隱私模式。應用程式會在擷取像素前，替換 IP 位址、主機名稱、案件內容、擷取檔名、機密、電子郵件、本機路徑與精確位置。

```bash
DOCS_DATA="$(mktemp -d)"
cp tests/fixtures/e2e_small.pcap "$DOCS_DATA/e2e_small.pcap"
# 在 Linux 上，mktemp -d 預設權限為 0700；請授予容器 uid 1000 寫入權限
# （例如提權變更擁有者，或在私用暫存目錄使用 chmod 0777 "$DOCS_DATA"）：
sudo chown -R 1000:1000 "$DOCS_DATA"
PCAP_HUNTER_DATA_BIND="$DOCS_DATA" make docker-up
# 以 1440 × 1000 開啟各個視覺導覽路由，並加上 ?privacy=1 後擷取。
```

隔離的資料掛載可避免本機案件、金鑰、快取或先前擷取進入文件。提交前請逐一檢查 `docs/images/workbench-v3/` 的畫面，並執行儲存庫的敏感值檢查。`scripts/capture_screenshots.py` 仍可用來產生舊版 Streamlit 使用手冊圖片。

### 測試紀律

PCAP Hunter 使用**與生產環境相同形狀的測試資料**，而非簡化的輸入。標準範例請見 `tests/test_pdf_integration.py`——真實的 `CorrelationSignal` dataclass、真實的 pandas DataFrame，以及管道實際產生的巢狀 dict 形狀。新增 PDF 章節或圖表時，請同步擴充對應的整合測試。

---

## 說明文件

- **[v3 工作台使用手冊（繁體中文）](workbench-manual.md)** — React 工作台完整操作指南
- **[v3 Workbench Manual (English)](../en/workbench-manual.md)** — 英文工作台使用手冊
- **[預先建置映像檔安裝指南（繁體中文）](install-prebuilt-image.md)** · **[Install the Prebuilt Image (English)](../install-prebuilt-image.md)** — 拉取與驗證多架構 GHCR 發佈映像檔
- **[整合 API 參考文件](../API.md)** — 由 OpenAPI 自動產生的路由與結構參考、認證與設定（英文）
- **[API 整合指南（繁體中文）](api/README.md)** — SIEM / SOAR 整合範例
- **[代理程式操作說明（繁體中文）](AGENT_USAGE.md)** · **[Agent Usage & MCP Setup (English)](../AGENT_USAGE.md)** — 案件範圍憑證與本機 stdio MCP
- **[舊版使用手冊（繁體中文）](USER_MANUAL.md)** · **[Legacy Streamlit User Manual (English)](../en/USER_MANUAL.md)** — 選用的舊版 `make run` 介面
- **[English README](../../README.md)** — 英文版說明

---

## 授權條款

[MIT License](../../LICENSE) — 詳情請見授權檔案。

### 代理程式威脅獵捕存取

透過 **Settings → Agent access** 可建立限於指定案件與操作、具到期時間的憑證。代理程式可查詢完整的已保存證據與流量清冊、引用不可變快照、將擷取檔提交至隔離的離線工作器，並附加可供分析人員審閱的調查草稿。代理程式憑證無法管理金鑰、變更設定、刪除案件或選擇外部模型端點。

本機 stdio MCP 轉接器使用官方 SDK 與相同的已驗證 API。詳見[代理程式操作說明（繁體中文）](AGENT_USAGE.md)、[Agent usage and setup (English)](../AGENT_USAGE.md)與[實作與發佈計畫](../AGENTIC_RELEASE_PLAN.md)。請保持工作台與 API 僅綁定本機回環介面。Compose 部署會保留已儲存資料，並將離線代理程式解析與應用程式憑證隔離。
