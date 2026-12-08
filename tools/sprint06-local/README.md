# SP06-INT1 本機離線試用包與交接指引

本機環境為 Windows、Rancher Desktop 的 Moby 引擎與 Docker Compose、Python（`cryptography`、`PyJWT`）、Node.js 22 及 Windows PowerShell。本包附固定映像、Compose、免插件 CLI、備份與災時讀者、整合驗收器。每次執行建立一個新的單 Owner 部署，使用隨機回環埠、獨立的原卷、替代卷、備份卷與設備目錄。以下指令從 PowerShell 執行。

## 從空白專案獨立驗收

1. 取得 `sp06-int1-local.zip`，用交付報告中的 SHA-256 核對壓縮包。解壓到**新目錄**，再核對包內每一個檔案。將下列路徑改成自己的本機位置。

   ```powershell
   $archive = 'D:\KagishiroTrial\sp06-int1-local.zip'
   $kit = 'D:\KagishiroTrial\sp06-int1-kit'
   $run = 'D:\KagishiroTrial\sp06-int1-owner'
   Get-FileHash -Algorithm SHA256 -LiteralPath $archive
   Expand-Archive -LiteralPath $archive -DestinationPath $kit
   Set-Location -LiteralPath $kit
   python -B tools/sprint06-local/bundle.py verify
   ```

2. 確認本機 Rancher 已開啟 Moby，Docker 的 `default` 指向本機 socket。以自己的驗收者代號執行下列命令。驗收器只載入包內映像，檢查其 ID，先確認新專案沒有既存容器與卷，再開始操作。檔案與來源卷各會保留數百 MiB 的合成附件，請預留數 GiB 空間。

   ```powershell
   python -B tools/sprint06-local/run.py $run --reviewer independent-reviewer
   ```

   預設產生合成 Master Password。加上 `--prompt-master` 可在本機自行輸入測試密碼。為了讓同一 Windows 使用者在關閉終端後繼續試用，操作目錄以 Windows CurrentUser DPAPI 保護測試密碼，另存原本以主密碼加密的設備設定檔。只有可公開的 `evidence.json` 適合附在報告，請將 `$run` 留在自己的機器。

3. 留意輸出的 install、normal、outage、isolated reads、switch 五個階段。正常輪在同一部署對六種附件測點各新增、修改一次。無附件的第一次新增、修改同時用來核對 AC01 的重新開啟與重建。故障輪換一筆 item，依原提交計時，再停止主庫、登入、worker 並隔離實讀。切換輪選正常輪含 1 MiB 附件的 v2 還原到新卷並續寫 v3。第二設備使用合成的既有配對材料，災前先證明能取回同一筆資料，再由原設備簽章撤銷。

4. 開啟 `$run\evidence.json`，核對四個 AC、`timingStudy` 的來源與目的觀測、隔離狀態、逐版清單及實讀摘要。五秒從主庫提交開始。預傳發生在 T0 前，保留開始／備妥的主機單調時鐘與位元組數。故障輪已逾時的版本沿用原 T0。驗收器會保留可判讀的逾時或誤差跨界結果。若中途出錯，證據記錄中斷階段，排除原因後另選新的驗收目錄重跑。

## 接手保留的部署

保持解壓的套件路徑及驗收資料夾可用。成功後打開 `$run\handoff.json` 取得目前部署、Vault、來源卷、項目 ID 與入口。替代卷成為可寫來源，原卷保留供稽核。從同一 Windows 帳戶可自行讀回、修改或新增合成 item。

```powershell
Set-Location -LiteralPath $kit
python -B tools/sprint06-local/owner.py get $run
python -B tools/sprint06-local/owner.py edit $run
python -B tools/sprint06-local/owner.py add $run
python -B core/infra/local/backup-deadline/ops.py status "$run/replacement-backup.json"
python -B core/infra/local/persistent-stack/stack.py status "$run/install"
```

`get` 在自己的終端顯示合成項目。也可用 `--item <ID>` 指定 item。日常停機及復機用同一套件的 `stack.py stop`、`stack.py up`，參數皆為 `"$run/install"`。備份角色維持原專案配置，重新安裝／核對使用 `persistent-backup/install.py install "$run/replacement-backup.json"`，監測服務使用 `backup-deadline/ops.py install "$run/replacement-backup.json"`（路徑均在 `core/infra/local` 下）。災時的詳細預覽及切換步驟見 [03B 操作指引](../../core/infra/local/volume-restore/README.md)，原史與備份有缺口時依該指引保留唯讀。
