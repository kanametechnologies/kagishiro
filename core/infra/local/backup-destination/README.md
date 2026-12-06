# 本機可攜檔案備份目的地

SP04-05 用獨立檔案卷保存密文物件、逐版本清單與基準切點。Rancher Desktop 使用首批已驗收的本機 Moby 映像；Compose 設定 `pull_policy: never`。SQLite 來源目錄在本卡是已加密測資的適配器，後續補傳工作可使用下列相同的目的端契約。[Story](../../../../docs/stories/sprint-04/sp04-05.md) · [逐條報告](../../../../docs/reports/sp04-05/README.md)

## 啟動與讀取

由儲存庫根目錄執行，使用新的專案名稱。已有保留卷時沿用原來源與 Vault 識別。備份服務比對卷中既有的 scope 和簽署公鑰指紋。獨立讀者啟動及匯出只需目的端與讀取角色。

```powershell
$env:KAGISHIRO_LOCAL_IMAGE = 'kagishiro-sp04-local:ef40a320eef61e95'
$env:SOURCE_ID = 'trial-source'
$env:VAULT_ID = 'trial-vault'
$env:BASELINE_SECONDS = '3600'
$config = @('-p','kagishiro-backup-trial','-f','core/infra/local/backup-destination/compose.yaml')
docker compose @config up -d --wait destination source reader snapshot
docker compose @config exec -T source /usr/bin/python3 -B snapshot.py once
docker compose @config exec -T reader /usr/bin/python3 -B reader.py
docker compose @config exec -T reader /usr/bin/python3 -B reader.py --export /tmp/verified-export
docker compose @config cp reader:/tmp/verified-export ./verified-export
docker compose @config down
```

`BASELINE_SECONDS` 是兩次排程執行之間的等待秒數。上方空白適配器產生已簽署的 cut=0、空版本陣列。其後第一筆 item 的來源 seq=1、item version=1、previous=null，獨立發布後才有首版完成回執。可另依下方驗收命令產生有附件與包裝的測試來源，走寫入、隔離及獨立匯出。匯出工具要求新的輸出路徑，逐檔驗證後才發布完整匯出目錄。

## 寫入與讀取契約

一個目的端配置對應一組固定的 `source`、`vault`。兩個 Unix socket 各有獨立產生的 bearer 憑據，身分檔只掛到該角色；目的端從收到請求的 socket 決定允許的方法。客戶端以 `api.request(method, path, bytes)` 取得 HTTP 狀態和回覆位元組，或用 `api.checked` 要求成功。四個服務均使用各自的 `network_mode: none`，無宿主機埠。來源卷只掛至來源與排程，目的端不掛來源卷。讀者只掛讀取能力卷與唯讀程式碼。讀者可按版本清單取出被引用物件。

| 角色與操作 | 資料與結果 |
| --- | --- |
| 寫入 `PUT /objects/{sha256}` | 傳入密文位元組與 Content-Length，逐塊重算摘要。先 fsync 暫存檔，以不可取代的連結落在目的端物件卷，再 fsync 目錄。相同內容重送可取得相同引用。 |
| 寫入 `PUT /versions/{seq}` | Manifest 包含 schema、source、vault、來源整數 seq、item、version、operation、previous 和 objects。previous 為同一 item 前版清單的 SHA-256，首版填 null。每個引用含 kind、name、revision、size、sha256，至少一筆 item 與一份 keywrap，附件按版本列入。目的端查已提交前版、檔案長度和實際摘要；材料未齊回 409。原始發布回 201，同內容重送回 200 與同一簽署回執，同一序位或 item 版本的相異資料回 409。 |
| 寫入 `PUT /baselines/{cut}` | schema、source、vault、cut 與 versions。versions 依來源序位 1 至 cut 列已簽署版本的 manifest 摘要，涵蓋每一歷史版本。空庫 cut=0。缺一個版本或不符拒絕發布。排程從來源 SQLite 的同一讀取交易決定切點、讀取該份目錄與引用密文。稽核日誌留 `baseline-cut` 與 `baseline-complete`。 |
| 讀取 `GET /catalog`、`/baselines/{cut}`、`/versions/{seq}` | 分別取得已發布 ID、基準及版本的簽署回執。回執含 manifest、sha256、signature。摘要與 Ed25519 簽章涵蓋排序後的 UTF-8 JSON（無額外空白、非 ASCII 原文）。讀者依預置公鑰、scope、序位、前版關係核對。 |
| 讀取 `GET /versions/{seq}/objects/{sha256}` | 回傳該已發布版本引用的物件。reader.py 將實際讀回位元組的長度和摘要與簽署清單獨立比對；匯出目錄含 objects、versions、baselines、signer.pub。可攜檔只有密文及公開驗證材料。離線驗證者應與災前可信管道留存的 signer 指紋核對。 |

SQLite 適配器接受連續來源序位的版本清冊；備份工作要依來源設備及操作 ID 保持唯一提交語意，並把所需的所有 keywrap 及附件列入清單。目的端驗證已聲明的材料。遺漏應有附件的來源清單、設備層的檔案授權與解密，需由獨立預期、06 的授權讀者及 INT2 的真實提交清冊再驗。來源認證不等於有權刪除已保留版本。目的端或 Rancher 管理者仍能管理本地卷。

## 獨立驗收

```powershell
python -B core/infra/local/backup-destination/verify.py docs/reports/sp04-05/local-review.json
```

輸出使用新檔名。驗收器檢查 Rancher Moby 和既有映像 ID，為每輪建立唯一專案、不同來源／Vault 與新卷。在隔離的生成器建立預先加密的合成資料，之後從正式 socket 寫入，再從新讀者重新取回；只清理此次建立的專案與卷。證據列出拓撲、來源切點、拒絕碼、整份清冊與匯出檔的 SHA-256。

本配置的共同故障域包括 Windows 主機、Rancher VM、Moby 引擎、宿主實體儲存與電源。站外遷移要固定獨立帳戶、身分恢復及撤銷來源、簽章信任起點、遠端耐久寫入／條件發布、網路隔離與可用性；另量上行、重送、物件可見時間、取回耗時、跨區費用及完整曆月服務可用率。
