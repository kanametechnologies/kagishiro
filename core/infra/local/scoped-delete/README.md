# 本機 Rancher 永久刪除

Owner 可透過互動命令列刪除單一項目、其目前版本的一個附件、指定手動快照，或退役整個 Vault。入口使用 SP06-01 的 CA 與設備登入、SP06-05 的加密記錄、SP06-06 的附件綁定，以及 SP06-07 的主密碼逐次確認金鑰。驗收程式會為每一回合建立獨立合成部署。

## 操作已安裝的本機部署

先完成 SP06-01、02、04、07 安裝，及 Owner 確認金鑰的配置。以下 PowerShell 變數分別代表既有的來源安裝目錄、備份設定 JSON、SP06-07 配置時保存的公開信任檔、Owner 加密設定檔及加密確認金鑰。reader、worker 及手動快照服務應可用。首次啟用將來源、Vault、備份簽章公鑰、Owner 設備及最短保留秒數固定至此庫。

```powershell
$purge = 'core/infra/local/scoped-delete/purge.py'
python -B $purge $deployment enable $backupConfig $publicTrust
python -B $purge $deployment stop $backupConfig $publicTrust
python -B $purge $deployment enable $backupConfig $publicTrust
python -B $purge $deployment recreate $backupConfig $publicTrust
```

後續啟停與重建請使用上述入口，以保留掛載的手動快照卷、唯讀交付進度卷及本卡的背景工作程序。SP06-01 的一般 `stack.py up/recreate` 會以基本配置重建 backend，刪除服務及背景工作會隨之離線。重新以相同部署設定執行 `enable` 可接續原作業。

```powershell
python -B $purge $deployment inventory $ownerProfile
python -B $purge $deployment remove $ownerProfile $wrappedPolicyKey item $itemId $currentVersion
python -B $purge $deployment remove $ownerProfile $wrappedPolicyKey attachment $itemId $currentVersion
python -B $purge $deployment remove $ownerProfile $wrappedPolicyKey backup $manualSnapshotOperation $signedCut
python -B $purge $deployment remove $ownerProfile $wrappedPolicyKey vault $vaultId $currentCut
python -B $purge $deployment status $ownerProfile $deletionOperation
```

`inventory` 列出各項目目前版本及來源序號 `cut`。快照使用 SP06-07 回執的操作 ID 與簽署切點；整庫使用部署設定的 Vault ID 與目前來源序號。新資料或快照改變確認範圍時，請重新取得預覽。每個預覽逐列顯示版本、附件位置、手動快照是否涵蓋目標、是否選中，以及 UTC 到期時間。記下回傳的刪除操作 ID。輸入 `yes` 並重新輸入 Master Password 後才會送出簽章。回覆遺失時可用相同 ID 查 `status` 的已處理次數與待辦。

| 選取 | 日常主庫 | 手動快照 | 歷史與外部副本 |
| --- | --- | --- | --- |
| 項目 | 寫入客戶端加密刪除版本並封鎖項目 ID。覆寫原有版本的來源密文，保留長度與原始雜湊座標，讓已簽署的歷史仍可核對 | 仍可讀，預覽列出涵蓋此次刪除的各份快照 | 不可變增量卷保有已交付的舊版 |
| 附件 | 核對目前版本及隨機 slot，寫入保留其他欄位的新版本。封鎖所選版本的檔案路由，已無其他引用的密文檔會解除連結 | 所有快照仍照各自範圍可讀 | 其他版本、外部匯出仍可能保有檔案 |
| 指定快照 | 主庫可繼續讀寫 | 僅所選快照列入清除。最短保留期內仍可讀；期限到且工作服務運行時，清除實體目錄並回寫原 SP06-07 回執 | 同切點的其他手動快照與增量卷仍可讀 |
| 整庫 | 對剩餘項目簽入加密刪除版本，停止日常取用與新寫入，逐一處理來源密文及附件。已逐筆清空的庫也可退役 | 在來源確認交易內固定全部現存快照並停止建立新快照。每份依自己的期限清除 | 已簽署的新切點可重建有效集合；既有的不可變歷史仍可復原舊值 |

手動快照最低保留期採既有備份設定的 `retentionSeconds`，起點是快照完成發布的時間。過期會使被選快照可清除，未選快照仍可讀。作業暫停時可能晚於期限完成，可用回執核對。`incrementalArchive.physicalExpiry = null` 表示原生增量卷沒有逐版實體清除期限；切點輪替不會抹除其中的歷史物件。有原備份、金鑰和授權設備者仍可復原。部署無法盤點外部離線匯出、檔案系統快照、磁碟底層殘留及另一設備先前取得的明文。

## 獨立重跑

從儲存庫根目錄執行，替換成尚未存在的路徑。每回合建立隨機 Compose 專案、卷、埠及合成資料。測完清理該回合的容器與卷，工作目錄保留在本機供檢查。可供分享的輸出是最後一個 JSON 檔。

```powershell
python -B core/infra/local/scoped-delete/acceptance.py .trial/sp06-08/review-main .trial/sp06-08/review-main.json
python -B core/infra/local/scoped-delete/acceptance.py .trial/sp06-08/review-empty .trial/sp06-08/review-empty.json --empty-heads
```
