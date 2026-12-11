# 安裝預先建置的 PCAP Hunter 映像檔

以 `v` 開頭的發行標籤會發布一個同時支援 Linux amd64 與 arm64 的 GHCR 映像檔。發行流程會在原生架構的執行環境建置，執行與 CI 相同的容器驗收檢查，並在 Trivy 檢查通過後才發布。每個架構的映像檔都有 CycloneDX SBOM 簽章證明；多架構清單與各架構映像檔也都有 SLSA 來源證明。

## 下載並啟動

Compose 檔案與映像檔請使用相同的發行標籤。將 `vX.Y.Z` 換成已發布的標籤（可在 GitHub Releases 頁面查詢）。GHCR 套件必須設為公開，才能免登入下載；若首次發布後下載遭拒，請聯絡維護者將套件可見度設為公開。

在 Linux 上，容器以非特權身分 `uid 1000`（`gid 1000`）執行，啟動 Compose 前請先確認 `./data`（或 `PCAP_HUNTER_DATA_BIND` 指定的目錄）已存在且可由 `uid 1000` 寫入——若您的主機 UID 不是 `1000`，請以提權方式變更擁有者（例如 `mkdir -p ./data && sudo chown -R 1000:1000 ./data`），或對該綁定路徑授予 `uid 1000` 等效寫入權限。`pcap-hunter-jobs` 與獨立的代理程式啟動器都需要 Docker socket 的群組權限，因此 Compose 需要 `DOCKER_GID`（容器所見的 socket 群組 ID），未設定時會拒絕啟動。下方的 `export DOCKER_GID=…` 指令會向剛下載的映像檔查詢此群組（Docker Desktop 為 `0`）。之後執行 `docker compose` 時也要保留此環境變數。

```bash
git clone https://github.com/ninedter/pcap-hunter.git
cd pcap-hunter
git fetch --tags
VERSION=vX.Y.Z
git checkout "$VERSION"
export PCAP_HUNTER_IMAGE="ghcr.io/ninedter/pcap-hunter:$VERSION"
docker pull "$PCAP_HUNTER_IMAGE"
export DOCKER_GID="$(docker run --rm --pull never --network none -v /var/run/docker.sock:/var/run/docker.sock:ro "$PCAP_HUNTER_IMAGE" python -c 'import os, sys; print(os.stat(sys.argv[1]).st_gid)' /var/run/docker.sock)"
docker compose pull
docker compose up -d --no-build
curl -fsS http://127.0.0.1:8501/healthz
```

開啟 <http://127.0.0.1:8501>。Compose 的 UI、API、工作服務（`pcap-hunter-jobs`）與代理工作程序都使用 `PCAP_HUNTER_IMAGE`；之後執行 `docker compose` 時也要保留此環境變數。`--no-build` 可避免在本機編譯 Zeek 與 TShark。案件資料存放於資料掛載目錄（預設為 `./data`），已保存的設定存放於 `pcap-hunter-home` volume，加密金鑰則存放於獨立的 `pcap-hunter-config-keys` volume。備份或還原前，請先暫停提交。請讓 API 中介服務（`pcap-hunter-api`）與代理程式啟動器（`pcap-hunter-agent-worker`）繼續執行，直到所有佇列中及執行中的代理工作都進入 `done`、`failed` 或 `cancelled` 狀態，以便 API 中介服務將成功的結果儲存至 SQLite。接著停止 UI、API、代理程式啟動器及其他會寫入資料的程序，並讓 `pcap-hunter-jobs` 完成執行中的工作後停止。請一併備份資料掛載目錄與兩個 volume，並在重新啟動任何會寫入資料的程序前還原完整備份。Compose 預設啟用 `PCAP_HUNTER_PRESERVE_SAVED_DATA=1`，此設定僅保護 API 每小時清理中的已保存案件不會過期（持久化案件證據保留於 SQLite，隔離工作結束時會丟棄完整 Zeek 記錄，原始擷取檔與提取檔則依各自期限清理）；舊上傳檔、快取 PDF 與已完成工作的每小時清理僅在 `pcap-hunter-api` 中執行。若要變更提取檔的保存期限，請在 `pcap-hunter-api` 與 `pcap-hunter-jobs` 設定相同的 `PCAP_HUNTER_CARVED_TTL_DAYS`。

每個擷取分析預設使用停用網路的暫用容器。UI、API 與解析容器均無 Docker socket。磁碟型 `pcap-hunter-job-input-staging` 暫存每個執行中擷取分析的快照，`pcap-hunter-job-staging` 則以有容量上限的 tmpfs 暫存結果。請為快照預留磁碟空間。這兩個暫存 volume 不屬於案件備份。Docker Engine 須支援 API 1.47 以上及預設 seccomp 設定。[工作服務設定](README.md#執行工作服務)

升級前請完成案件資料及設定備份。新版服務在啟動時會自動遷移 SQLite 資料庫。

## 驗證已發布的映像檔

安裝 Docker Buildx、`jq` 與 GitHub CLI（`gh`），並執行 `gh auth login`。如果 CLI 要求登入容器登錄服務，請參考 GitHub 的[簽章證明驗證說明](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)。

```bash
docker buildx imagetools inspect "$PCAP_HUNTER_IMAGE"
gh attestation verify "oci://$PCAP_HUNTER_IMAGE" \
  -R ninedter/pcap-hunter \
  --signer-workflow ninedter/pcap-hunter/.github/workflows/release.yml

for arch in amd64 arm64; do
  digest=$(docker buildx imagetools inspect --raw "$PCAP_HUNTER_IMAGE" |
    jq -r --arg arch "$arch" \
      '.manifests[] | select(.platform.os == "linux" and .platform.architecture == $arch) | .digest')
  test "$digest" != null && test -n "$digest"
  gh attestation verify "oci://ghcr.io/ninedter/pcap-hunter@$digest" \
    -R ninedter/pcap-hunter \
    --signer-workflow ninedter/pcap-hunter/.github/workflows/release.yml \
    --predicate-type https://cyclonedx.org/bom
done
```

第一個驗證指令檢查多架構清單的 SLSA 來源證明；迴圈則依各架構的 digest 驗證 CycloneDX SBOM 簽章證明。發行流程也會將每個架構的完整 SBOM 與 Trivy 結果保留為 Actions 成品 14 天。若要固定使用已檢查的清單，請將 `PCAP_HUNTER_IMAGE` 設為 `ghcr.io/ninedter/pcap-hunter@sha256:<清單 digest>`，再執行 `docker compose up -d --no-build`。

穩定版若為最新的適用版本，會更新 `MAJOR.MINOR` 與 `latest` 別名；預覽版只會有完整的 `vMAJOR.MINOR.PATCH-後綴` 標籤。
