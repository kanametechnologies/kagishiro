# 本機 Chrome 登入項目與安全筆記

SP07-06 將已授權 Chrome 設備接到原有的 SP06 Vault。清單按 ID 選取，詳情會從 Gateway 重新取得最新密文並在 Chrome 內解密。支援一般登入、安全筆記，以及它們的自訂文字欄位。帶附件的項目會標示「附件項目」，一般編輯器無法開啟或覆寫。

## 在本機啟用

準備已啟用 SP07-04 的專用本機部署，以及已成功首次獨立讀回且對應同一來源卷的 SP06-02 異構備份。以下路徑以 Windows PowerShell 為例。程式沿用本機工具與映像。

```powershell
$installation = 'D:\KagishiroTrial\installation'
$pairTools = '.trial\sp07-04-tools'
$backup = 'D:\KagishiroTrial\backup.json'
$package = 'D:\KagishiroTrial\chrome-items'
python -B core/infra/local/chrome-items/enable.py $installation $pairTools $backup $package
```

建置目標須為新建或空目錄。程式核對部署、備份綁定和進度卷後，加入讀取回執的路由；來源卷保留，其他自訂 backend 組合會要求先核對其配置。輸出含 `chromium/`、`chromium.zip` 及 `checksums.json`。

1. 依 [SP07-04 操作說明](../chrome-devices/README.md) 配妥專用 Chrome 設定檔、當前安裝的 TLS CA 與 `WebRequestSecurityInfo`。在 `chrome://extensions` 載入最終位置的 `$package\chromium`。未封裝插件搬到另一個絕對路徑，Chrome 可能指派新的插件 ID 與儲存空間。先固定最終路徑再授權；已有資料的 Vault 要由舊設備批准新身分。
2. 在插件的「設備管理」完成部署核對及設備配對，按「登入項目與安全筆記」再核對部署。用目前 Master Password 及本機新發放的 Owner、MFA 登入碼解鎖。簽署和伺服器設備登記沿用配對的身分。
3. 選取項目或建立登入／安全筆記。編輯後在「本次操作的 Master Password」確認並儲存。已存密碼預設留空；沒有編輯密碼欄時會保留原密碼。「揭示密碼」會重新驗密，並核對正在顯示的 ID、版本及回執。
4. 選取詳情可看到 ID、版本、操作 ID 及密文 SHA-256。主庫已儲存後，備份狀態會獨立更新。若版本衝突，重新拉取後再決定是否套用變更；若回覆中斷，「核對或重試原操作」可在當前解鎖頁用原密文與操作 ID 重試，重開後則用公開回執定位原提交。
5. 切換分頁會鎖定編輯器並丟棄尚未送出的草稿。切換前先確認儲存結果；返回時使用新的登入碼和 Master Password。

## 驗收

從儲存庫根目錄執行。驗收會建立獨立來源與備份專案、專用設定檔及合成資料，使用真實 Chrome 和原設備客戶端，結束時清理該輪 Rancher 資源。輸出路徑必須是新檔。回覆中斷的測試用服務只在這個驗收專案中啟動。

```powershell
python -Bu core/infra/local/chrome-items/acceptance/run.py .trial/sp07-06-owner.json
python -B docs/reports/sp07-06/review.py
```

[Story 卡](../../../../docs/stories/sprint-07/sp07-06.md) · [驗收報告](../../../../docs/reports/sp07-06/README.md) · [備份配置](../persistent-backup/README.md)
