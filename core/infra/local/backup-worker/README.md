# 本機 SQLite → 獨立檔案目的地補傳

單一 Owner 的來源停止寫入，甚至所有使用者頁面都關閉後，Rancher 仍會依 SP04-04 的持久序號讀取每版密文，再送到 SP04-05 的寫入端。工作容器有自己的進度卷，來源卷及目的端寫入能力卷均唯讀掛載，容器停用網路。本機提供獨立的 read 角色，能對完成回執、引用物件及內容摘要另行核對。[Story 與 AC](../../../../docs/stories/sprint-04/sp04-07.md) · [實測報告](../../../../docs/reports/sp04-07/README.md)

## 接到本機試用部署

從儲存庫根目錄操作。先在自己選定的試用部署中新增一筆 item。使用 `docker inspect <來源容器>` 查出資料卷實名，從該庫的 `SELECT source_id FROM item_backup_cut` 取得來源 ID。擴充來源另讀 `SELECT vault FROM vaults` 取得公開 Vault ID。免插件來源讀 `SELECT result FROM vaults` 取得 Vault ID。兩庫應分別配置獨立目的端與進度卷。數值請填入來源的實際值。

```powershell
$env:KAGISHIRO_LOCAL_IMAGE = 'kagishiro-sp04-local:ef40a320eef61e95'
$env:SOURCE_VOLUME = '<來源資料卷名稱>'
$env:SOURCE_DB_FILE = 'web.sqlite'  # 擴充來源填 enrollment.sqlite
$env:SOURCE_ID = '<item_backup_cut 的 source_id>'
$env:VAULT_ID = '<原 Vault ID>'
$stack = @('-p','kagishiro-web-backup','-f','core/infra/local/backup-destination/compose.yaml','-f','core/infra/local/backup-worker/compose.yaml')
docker compose @stack up -d --wait destination reader worker
docker compose @stack exec -T worker /usr/bin/python3 -B /worker/worker.py status
docker compose @stack exec -T reader /usr/bin/python3 -B reader.py
docker compose @stack down
```

以原專案名和同一組身分、資料卷重新啟動即可接續。保留 `progress`、`archive`、`authority`、兩個角色卷及原來源卷。這個服務讀現有主庫，在自己的 SQLite 中寫進度；範例的獨立驗收一律建立全新卷。

### 在來源頁面顯示最後可還原版本

工作程序啟動後，來源服務可用唯讀掛載查詢它已驗過簽章的回執。找出 worker 的 `/progress` 實際卷名，將以下覆寫檔加到**原來源 Compose 專案**，沿用原專案名稱、埠號、映像及 Vault 卷。下例的 `$stack` 是上方的**備份專案**參數。

```powershell
$workerId = docker compose @stack ps -q worker
$worker = docker inspect $workerId | ConvertFrom-Json
$env:KAGISHIRO_PROGRESS_VOLUME = ($worker.Mounts | Where-Object Destination -eq '/progress').Name
```

免插件來源原有的 `-f core/infra/local/web-demo/compose.yaml` 之後加上 `-f core/infra/local/web-demo/backup-status.yaml`；擴充來源在原 `rancher/compose.yaml` 和 `rancher/trial.yaml` 後加上 `-f core/infra/local/rancher/backup-status.yaml`。以原參數及該覆寫檔執行 `docker compose … up -d --wait`。兩種來源各對應自己的 worker 進度卷。

來源先驗 Owner 的既有讀取權限，再核對卷中的來源、Vault、基準切點、版本序號、操作 ID 和密文摘要。可還原版本取自指定目的端已驗簽且已結清的固定清單。卷未連接或證據無法對上時，API 仍會回主庫版本並將 `observed` 設為 `false`；成功讀到相符清冊但尚無該 item 的完成回執時，`observed` 為 `true`、`recoverableVersion` 為 `null`。此狀態表示最近一次可證的版本。目的端當下的可用性另由 reader 實讀。[擴充來源覆寫檔](../rancher/backup-status.yaml) · [免插件來源覆寫檔](../web-demo/backup-status.yaml)

## 如何理解狀態

- `pending`、`settled`、`latestAcknowledgedByItem` 分別是已觀測待件數、已取得目的端驗簽回執數及各 item 的最高已確認版本。未收到確定結果時會重投完整且相同的物件與固定清單，目的端用 200 回原簽署結果。來源資料庫或工作程序剛恢復時，須等工作程序重新讀取 feed。要查目的地當下是否可讀，可用獨立 reader 核對。
- `jobs` 保留來源 seq、item 版號、操作、來源摘要、嘗試數、預期與已確認清單摘要，以及第一次觀測和結清時間。`precommit_utc` 是來源交易內的 UTC 觀測，`first_seen_ns` 是 worker 第一次看到已提交行的 UTC 時間。歷史版本可沒有原時間。重送與服務重啟都保留原觀測。兩欄沒有時基校驗時，五秒時效仍需外部提交界線與目的端觀測。本卡測試用同一 Linux VM、同一開機的單調鐘直接夾住提交，再由獨立讀者證明逾時當下仍缺版。
- `oldestPendingObservedAgeNs` 是最舊已發現工作從首次觀測至今的時間，零代表沒有已發現的待辦。`events` 依序記錄納入待辦、每次開始、故障重試、恢復、已結清及晚到的重複回執。重試間隔從 0.25 秒退避到最多 5 秒；來源序號保持順序。最早版本持續故障時，後續版本留在待辦。
- 工作程序先固定來源／Vault 身分及預期 manifest，使用 `/role/trust.pub` 驗目的端的 Ed25519 簽章和摘要，再用持久交易結清該序號。每個版本和每個操作可在讀者、來源及進度三份清冊交叉核對。服務輸出的「已確認」限於這個目的地和這份簽署清單。
- `initialBaseline` 記錄來源遷移切點及其已驗簽清單摘要。全新主庫先發布 cut=0。若來源已有歷史版本，待切點內所有序位都有簽署回執後，再發布該切點的完整基準。
- 支援 SP04-04 原有 login 本文；包裝物件取自該庫原來的 web header 或擴充 enrollment envelope，名稱為 `owner-slot`。所有公佈版本都含 item 及 keywrap。版本若有 SP04-08 附件資料列，worker 核對 Vault 包裝、附件名稱、版本、長度與摘要，從同一唯讀來源卷的 `objects/` 串流傳送密文，目的端驗真後發布該版清單。缺件、錯版或摘要不符時會保留待辦。

## 重新驗收

```powershell
python -B core/infra/local/backup-worker/verify.py docs/reports/sp04-07/local-review.json
```

使用新的證據檔名與既有本機映像。驗收器啟動兩個新的本機專案；一般故障輪保留命名目的卷，容量輪單獨配置 4 MiB 的目的端物件檔案系統。它只清理本輪建立且辨識出的測試資源。驗收注入、第二個持有舊回覆的 worker，以及有獨立測試權限的控制程式都放在 `acceptance/`；一般部署只用上方兩份 Compose。持有工作角色的程序能讀取來源密文、備份服務憑據與所掛來源卷內可讀檔案，限部署 Owner 控制；目的端讀者另持唯讀身分。
