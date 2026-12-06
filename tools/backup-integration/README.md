# SP04-INT2 本機重跑指引

在儲存庫根目錄使用已安裝的 Rancher Desktop（moby）、既有的 `kagishiro-sp04-local:ef40a320eef61e95` 映像、本機 Chrome、Node 與本機 Python（cryptography、PyJWT、websocket-client）。為每一輪指定全新輸出目錄。每條命令自建自己的 Compose 專案、資料卷、Owner、合成資料及測試設定檔。升級測試會在執行期間使用 18443 埠。保留至少 10 GiB 的本機可用空間。只保存去敏結果。

```powershell
$trialOut = "docs/reports/sp04-int2/my-review"
New-Item -ItemType Directory -Path $trialOut -ErrorAction Stop
python -B tools/backup-integration/trial.py web matrix "$trialOut/web-matrix.json"
python -B tools/backup-integration/trial.py extension matrix "$trialOut/extension-matrix.json"
python -B tools/backup-integration/trial.py web before "$trialOut/web-before.json"
python -B tools/backup-integration/trial.py web after "$trialOut/web-after.json"
python -B tools/backup-integration/capacity.py "$trialOut/capacity-ui.json"
python -B tools/backup-events/verify.py "$trialOut/upgrade-race.json"
python -B tools/backup-integration/legacy.py "$trialOut/legacy-read.json"
python -B tools/backup-status/verify.py web "$trialOut/ui-faults.json"
python -B core/infra/local/backup-worker/verify.py "$trialOut/worker-faults.json"
python -B tools/backup-history/verify.py "$trialOut/history.json"
python -B tools/backup-integration/adjudicate.py "$trialOut"
```

矩陣每種入口使用自己的主庫。來源接受實際頁面的帶權限 PUT；附件預傳使用本機測試介面。接收方使用獨立簽章的固定版本清單，還原使用 SP04-06 的原瀏覽器與 Master Password。每一輪以新專案執行正常、補傳前切斷、補傳後切斷與拒絕案例，並保存各自的結果。人工旁觀與自動驅動的角色記在該輪報告。

### 從空白專案到故障恢復

1. 從核對過的本機映像啟動原 Gateway／擴充服務或原免插件服務。每一組使用新的埠、瀏覽器設定檔與 SQLite 卷，由該組頁面建立 Owner 與 Vault。worker 的 `SOURCE_ID` 取自 `item_backup_cut`，`VAULT_ID` 取自該 Owner 的庫。以 `backup-destination/compose.yaml` 搭配 `backup-worker/compose.yaml` 啟動獨立檔案目的地、唯讀 reader 與 worker。來源只掛本次 worker 的唯讀進度卷。[實際 Compose 參數](../../core/infra/local/backup-worker/README.md)
2. 等待目的地發布空庫的簽署基準 cut=0。先固定備份公鑰、基準及災時驗證者公鑰，再進行第一次寫入。確認來源觀測器已看到空清冊、備份讀者已能驗簽，兩者的 Linux 開機 ID 相同。
3. `matrix` 依序跑無附件、空檔、1、10、25、100 MiB 三輪。每個明文附件的獨立答案先從本輪測試種子計算，寫入頁用本地 Vault key 加密。合成預傳介面在來源卷同步寫入密文物件、事先綁定下一個操作 ID 並在真實 item 提交交易納入該版引用。資料來源、工作程序及備份目的地皆經過實際磁碟與服務。每組寫完後檢查原頁重新拉取結果。
4. `before` 與 `after` 會在 v1 已可還原後暫時斷開目的端的寫入 socket，保留獨立讀者。兩輪都寫入三個版本並等待超過五秒。`before` 在目的地僅有 v1 時移除來源與工作程序，立即驗證可讀及缺失的版本。`after` 先關閉 Owner 瀏覽器，在原進度卷上重建 worker，再恢復原 socket；等積壓歸零才隔離來源。
5. 讀回時停止來源服務並解除所有運行中容器對來源卷的掛載。用目的地的唯讀角色匯出並核對先前封存的清單，從獨立恢復頁指定 item、版號、序號，使用原 Master Password 開啟。驗收方以合成答案核對四個欄位及完整附件。測試驅動會清理本次的一次性卷。
6. `timing.json` 的 `input` 提供 SP04-10 判讀器的原始輸入。由 UI 回執的 `operationId` 對應來源事件、目的清單、隔離讀回的 `operation` 及逐筆判定。五秒下界取 `max(0, T1低 − T0高)`，上界取 `T1高 − T0低`。未取得 T1 時保留空值；若期限後仍可證缺版，原版本已逾時。讀者驗證材料、簽署清單與前序鏈的結果，以及隔離後的實際解密，都是判定的一部分。
7. `capacity.py` 在獨立專案把目的物件目錄限於 4 MiB 的記憶體檔案系統以實際耗盡容量。核對滿載時的主庫讀值、待備份提示、獨立清冊及解除後的補傳與隔離讀回。這組的目的物件儲存在 RAM，判讀器將耐久 T1 列為證據不足，期限後確證缺版仍判失敗。
8. `legacy.py` 從首版試用包產生含三個既有版本的舊卷，停機後以唯讀方式複製到新卷。只啟動副本升級。等 worker 發布 cut=3 基準並在來源可用時固定信任材料，再停止來源，從原免插件恢復頁打開三版。它們原來的 T0 未留存，只列入還原清冊。

### 固定制品

壓縮包內的 `SHA256SUMS` 列出本輪程式與配置的逐檔摘要。重跑需使用 [SP04-INT1 原始試用包](../../docs/reports/sp04-int1/kagishiro-local-trial.zip)，放在儲存庫相同的相對路徑。若本機尚未載入映像，解開該試用包並以 `docker load -i image.tar` 載入。驗收器會核對完整的映像 ID。使用已安裝的本機工具即可重跑，所有服務都在該台 Rancher 主機上。
