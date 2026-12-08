# SP06-02　本機持久備份安裝與獨立讀回

為一個已初始化的單 Owner SQLite 來源配置四個常駐服務。worker 讀取來源交易事件並送出密文。目的端在另一個 named volume 上儲存物件、不可覆寫清單和簽章。snapshot 定時從來源的一致性讀取交易固定切點並發布基準。reader 只持有目的端讀取身分，重新驗簽、抓取各版本引用的所有位元組並核對長度及摘要。[Story 與 AC](../../../../docs/stories/sprint-06/sp06-02.md) · [沿用的目的端格式](../backup-destination/README.md)

## 安裝

1. 啟動本機 Rancher Desktop 的 Moby 引擎，載入 SP04 本機試用包的固定映像。從來源的安裝輸出核對資料卷、來源 ID 與 Vault ID。亦可從已授權的來源維運環境讀取 `item_backup_cut.source_id`，以 `vaults.vault`（註冊後端）或 `vaults.header` 內的 `vault`（免插件網頁）核對 Vault ID。首份驗收資料應由可信客戶端新增一筆合成 item。
2. 複製 [example.json](./example.json) 至 Owner 保留的本機目錄。指定獨有的 Compose `project`、已存在的 `sourceVolume`、新目的卷名 `archiveVolume`，以及 `database`、`sourceId`、`vaultId`。可接 `enrollment.sqlite` 或 `web.sqlite`。目的卷初次由本配置建立，重裝時須屬同一專案。`baselineSeconds` 設定排程間隔，`retentionSeconds` 設定排程切點的最低保留期，範例為一小時及三十天。
3. 從儲存庫根目錄執行下列命令。範例路徑指向已填好的 Owner 設定檔。

```powershell
python -B core/infra/local/persistent-backup/install.py install D:\KagishiroTrial\backup.json
python -B core/infra/local/persistent-backup/install.py check D:\KagishiroTrial\backup.json
```

`install` 驗本機引擎與映像 ID、分離各卷、驗來源識別，然後啟動服務，固定當下來源切點。目的地只能在所有引用版本齊備後簽署基準。另一個容器以 reader 權限讀回每版及每個物件，校驗來源期望的簽署清冊、keywrap 和附件。全部成功才回報 `ready: true`。第一次成功會以不可覆寫方式，在設定檔旁建立 `.binding.json`，記下部署綁定與公鑰摘要。請連同設定檔保存在 Owner 管理的位置。這份公開綁定的首次信任來自本機管理權限和剛建立的獨立目的卷。

來源已有 Vault、尚無 item 時會先安裝服務並回報 `first-version`。以來源的可信客戶端保存第一筆合成版本後，再次執行安裝。`check` 是無副作用的當前切點檢查，新寫入若已有逐版備份但下一份排程基準還沒發布，會回報目前切點無法獨立讀回。可等下次排程，或執行 `install` 要求即時發布。預設等候版本送達 45 秒，可用 `--wait` 指定秒數。檢查錯誤會輸出 `ready: false`、具體步驟及原因，並傳回非零退出碼。

## 保留與角色

同一切點只有一份內容簽章。排程每次成功皆記錄完成時間與 `retain_until`。重複成功可延長同一切點的最低保留期限。到期時已被新切點取代的排程登記可退出保留清單，最新切點仍保留。底層 SP04 物件及歷史版本是 append-only，既有歷史切點仍可驗簽及讀回；本卡的最低保留期限沒有物件擦除承諾。容量評估須計入這些歷史物件。writer 與 reader 走不同的 Unix socket，各持一份專屬授權材料，兩者都無法清除備份。Rancher 管理者仍可控制本機卷。

```powershell
docker --context default exec kagishiro-owner-backup-snapshot-1 /usr/bin/python3 -B /app/checkpoint.py policy
docker --context default logs --tail 12 kagishiro-owner-backup-snapshot-1
```

使用自己的 Compose 專案名稱替換上述範例前綴。所有客戶端關閉後，worker 與基準排程仍可處理已有的密文。如果寫入能力失效，先檢查 writer 卷掛載及角色是否與原目的端一致。如果獨立讀回缺件，先核對原目的卷、受信 signer 與物件完整性，從可驗證的副本修復缺件後重試。單一實體主機、引擎、電源及磁碟仍是共同故障域，異地與 VPS 需以獨立配置重驗。

## 用獨立專案重跑驗收

```powershell
python -B core/infra/local/persistent-backup/acceptance/verify.py .trial/sp06-02/my-review.json
```

驗收器使用新專案、空白來源和目的卷與單獨的測試者材料。每一個寫入客戶端程序在提交後退出。讀回者用已接受的 SP04 目的端 API，測試端另以原合成主密碼解開包裝，核對各版本的合成附件及加密刪除標記。本卡不操作插件。驗收器僅在自己新建的隔離卷暫時遮蔽寫入材料或密文，測後修復並回收該輪資源，去敏證據使用新檔名。[逐 AC 驗收報告](../../../../docs/reports/sp06-02/README.md)
