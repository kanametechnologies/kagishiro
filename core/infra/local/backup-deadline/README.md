# SP06-04　本機逐版備份狀態與告警

Owner 在安裝了 SP06-01 及 SP06-02 的 Rancher 主機上使用原備份配置。常駐 monitor 唯讀掛載來源與 worker 的進度卷，沿用 SP04-09 的來源、Vault、操作 ID、版本及簽署回執比對。它只把觀測時間、待備操作及最新狀態寫入獨立的 `monitoring` 卷。沒有發布網路埠。[原 Story](../../../../docs/stories/sprint-06/sp06-04.md) · [SP06-02 安裝配置](../persistent-backup/README.md)

## Owner 操作

從儲存庫根目錄使用已完成首次獨立讀回的 SP06-02 設定檔。啟用前會核對其綁定與目的端簽署公鑰指紋。每次查狀態或告警都會再驗配置的持久綁定，以及當前 monitor 的實際容器身分、來源與進度卷、來源／Vault、資料庫、目的卷名稱。查詢依該容器 ID 取本機狀態或日誌。目的服務離線期間仍可看見待備與告警。若升級較早缺少目的卷標籤的 monitor，使用同一份已綁定配置執行一次 `install` 以重建服務並保留觀測卷。

```powershell
$config = 'D:\KagishiroTrial\backup.json'
python -B core/infra/local/backup-deadline/ops.py install $config
python -B core/infra/local/backup-deadline/ops.py status $config
python -B core/infra/local/backup-deadline/ops.py alerts $config
```

| 狀態欄位 | 判讀 |
| --- | --- |
| `items.<id>.primary`、`state` | 主庫已耐久保存的最新版本及「已備份」或「已儲存／待備份」。 |
| `items.<id>.lastVerified`、`observed` | Worker 已驗簽並核對操作的最後可還原版本。回執未知時保持待備份。 |
| `pending`、`oldestObservedAgeNs` | 尚待確認的**版本數**及最舊版本自 monitor 首次見到以來的單調時鐘時間。除以十億換算秒。 |
| `alerts` | 首次實際觀測待備超過五秒即在 monitor 本機日誌記一筆 `backup-unconfirmed-over-5s`，附 item、版次、操作 ID。下一次查詢也會列出所有仍逾期的版本。 |

Monitor 每 250 ms 取樣，狀態最後一次更新超過兩秒便以非零退出碼回報過時。若主機重新開機，單調時鐘會重算，原始操作的五秒判定仍需正式時鐘與目的端證據。告警衡量「未確認備份」的等待時間。若簽署回執晚於實際發布，目的端仍可能已齊備。正式五秒判定採獨立讀者的觀測，並於主庫隔離後逐版解密核對。

## 在獨立專案演練

需要現有的 SP06-01 離線映像、Windows 上的 Python（含既有試用 stack 的 `cryptography` 和 `PyJWT`）、Node 及 Rancher Desktop Moby。由儲存庫根目錄執行。每條命令自建獨立專案，使用新檔名保留正式結果。

```powershell
python -B core/infra/local/backup-deadline/acceptance/verify.py normal .trial/sp06-04/normal-owner.json
python -B core/infra/local/backup-deadline/acceptance/verify.py fault .trial/sp06-04/fault-owner.json
python -B core/infra/local/backup-deadline/acceptance/verify.py fault .trial/sp06-04/scope-owner.json --check-status-binding
```

1. 正常輪以 01 的 TLS Gateway 新增 v1，連寫 v2、v3，重送 v2 的原操作，再讓兩個已驗證會話同時以 v3 為前版修改，只有勝方計為 v4。前三版依序預傳合成的 10、25、100 MiB 附件，沿用 SP04 預傳及原子引用。每版計時從主庫提交開始，選取、加密及預傳早於 T0。
2. 故障輪在另一個空白部署寫 v1，先用原設備實際解密，才在該專案將目的端的 writer socket 暫時移到測試用名稱。reader socket 維持正常。超過五秒後仍可向主庫提交並讀回 v2、v3。兩筆均等待超過五秒後，記錄告警、可讀版本及目的端缺件觀測。
3. 關閉測試 Gateway 與後端，保留來源交易卷。強制重建該專案的 worker，核對新舊容器 ID 與待補筆數，再把原 writer socket 接回。Worker 自原項目交易自動補傳。記錄補齊與故障逾時兩種結果。
4. 停止其餘來源服務及會掛載主庫的觀測者，確認沒有運行中容器掛載主庫卷。以 02 唯讀身分驗簽、匯出密文；03A 客戶端以原 Master Password 和設備證明逐版解密。03A verifier 直接唯讀掛載該部署仍可用的獨立設備目錄。演練完成會清理本次合成測資、專案與卷。

加入 `--check-status-binding` 會於中斷時暫停整個測試目的服務，再核對正確配置仍可查詢，錯誤的來源、Vault、來源卷與目的卷各自在狀態及告警查詢被拒。另以故意錯置同一欄位的本機綁定檔測試執行中容器的第二層身分檢查。該輪有獨立測資與完整的五秒結果。

JSON 中的 `timing.input` 可直接交給 [SP04-10 判讀器](../../../../tools/backup-timing/judge.py) 複算。原始樣本分別位於 `sourceClock` 及 `archiveClock`。兩個取樣程序共用本機 Linux 單調時鐘，每次記錄查詢的實際前後時間。T0 由最近一次交易尚不可見至第一次交易可見夾住；T1 由簽署清單尚不存在至首次驗簽並讀齊所有密文材料夾住。每個區間再外擴一奈秒。取樣延遲已在實際區間中。只有延遲上界 ≤5.000 秒且隔離讀回內容相符才判通過。已逾期而後補齊的版本繼續保留原始失敗。
