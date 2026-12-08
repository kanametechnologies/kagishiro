# 單一附件的本機版本讀寫與還原

本機每個新文件或附件的明文上限為 **100 MiB（104,857,600 B，含上限）**。客戶端選檔與加密時檢查長度，Gateway 的上傳及版本提交路徑核對密文上限 104,857,628 B（含 12 B nonce 與 16 B 驗證標籤）。上限按單檔計算；既有版本仍依原清單讀取。

SP06-06 在 SP06-01 常駐 stack 的同一 HTTPS Gateway 增加檔案路由。先選檔、用本機 Vault 金鑰加密、將完整密文預傳，再以條件寫入提交項目版本。版本、附件引用與 SP04 備份事件在同一 SQLite 交易提交。讀取時指定不透明 item ID 及版本，接收端核對 AEAD、長度與 SHA-256，再發布新輸出檔。[Story 與 AC](../../../../docs/stories/sprint-06/sp06-06.md)

## 與項目模型的契約

| 位置 | 資料 |
| --- | --- |
| 加密後的 item record | `{schema:"kagishiro-item-v1", state:"active", type:"document" 或 "identity", fields:{title:…}, custom:{…}, attachments:[{slot,name,length,sha256}]}`。name 是原始檔名，length 是明文位元組數，sha256 是明文摘要。slot 是每個版本隨機產生的 32 個小寫十六進位字元。 |
| 主庫版本及簽署備份清單 | 使用既有來源、Vault、隨機 item ID、版本與操作 ID。附件引用為 `{kind:"attachment",name:slot,revision:version,size,sha256}`，size 與 sha256 指密文。AAD 綁定來源、Vault、item ID、版本、槽位及修訂。同名檔案可以屬於不同項目或版本。 |
| 容量與可觀測範圍 | 本張 Story 單版本支援一個附件槽。遇到多槽的舊記錄會拒絕以此入口覆寫。儲存方可觀察匿名版本關聯、傳輸時間和密文長度（固定 28 B 開銷）；實際檔名、證件類型、持有人名稱及業務欄位都在密文內。 |

## 使用本機環境

以下 PowerShell 從儲存庫根目錄執行。先按 SP06-01、02 建立一個自己的本機試用部署及已授權設備，設定 `$install` 和 `$profile` 指向該部署目錄及設備設定檔。啟用 overlay 會重建該專案的 backend，保留資料卷；後續用相同命令啟動帶檔案路由的配置。[常駐部署](../persistent-stack/README.md) · [備份安裝](../persistent-backup/README.md)

```powershell
$tool = 'core/infra/local/versioned-files/files.py'
python -B $tool $install enable
$item = [guid]::NewGuid().ToString()
python -B $tool $install prepare $profile $item 0 .\private-record.json .\document.bin .\intent-v1
python -B $tool $install send $profile .\intent-v1
python -B $tool $install prepare $profile $item 1 .\private-record.json .\updated\document.bin .\intent-v2
python -B $tool $install send $profile .\intent-v2
python -B $tool $install get $profile $item 1 .\original-copy.bin
python -B $tool $install get $profile $item 2 .\updated-copy.bin
```

`private-record.json` 可使用下列合成內容，客戶端會依選取檔案計算附件資料。修改時提供要保留的完整業務欄位。操作目錄含密文物件與提交意圖；回覆遺失時對同一目錄重跑 `send`，沿用原操作 ID 及密文。使用未被占用的輸出檔名。命令會在本機提示 Master Password；線上讀寫另輸入本機測試收件器的 Owner／MFA 代碼。

若最新版本已有附件，更新必須保留完整物件引用，省略引用的一般項目寫入會被拒絕。既有歷史可包含較舊的帶檔版本與較新的無檔登入項目；最新版本為無檔時，原本的登入項目入口仍可繼續儲存。相同操作重試沿用原回執。

```json
{"schema":"kagishiro-item-v1","state":"active","type":"document","fields":{"title":"合成文件"},"custom":{}}
```

隔離還原需準備目的端匯出的已簽目錄、災前固定的公開 pins、可查詢現行設備狀態的獨立讀取驗證器，以及原授權設備設定檔。授權、檔案內容、版本鏈與最後的交付確認通過後，讀者才輸出檔案。下例選定 item v2；`$seq` 取自清冊中**該版的全庫提交序號**。[授權讀者與公開 pins](../persistent-restore/README.md)

```powershell
python -B $tool $install recover $profile $archive $pins $item 2 $seq .\restored-v2.bin
```

## 重跑獨立驗收

Windows、Python 3.12（cryptography、PyJWT）、Node.js 22、本機 Rancher Desktop Moby，使用 `default` 本機 context 和原 SP06-01 固定映像。輸出檔必須不存在。每輪保留去敏證據，自動清理其專屬容器、卷及暫存合成檔。大型檔案驗收需要數 GiB 暫存空間。

```powershell
python -B core/infra/local/versioned-files/acceptance.py .trial/sp06-06-repeat.json
```

驗收器先建立兩個持有不同金鑰的授權設備；第二台使用既有配對測資。每版由已授權寫端實走 HTTPS 上傳及提交。另一端在所有修改完成後循 HTTPS 開啟舊、新版，再停止主庫、登入服務及 worker 從檔案卷重讀。外部可見材料掃描以此次隨機的業務標記、檔名與內容標記為準。[逐條驗收報告](../../../../docs/reports/sp06-06/README.md)

## 依原版本讀回項目欄位

SP06-INT2 的本機獨立讀者可用 `recover-record` 讀取已簽署備份中的一般項目、附件項目與刪除標記。參數依序為原部署安裝目錄、動作、已加密設備設定檔、備份目錄、事前信任的讀者設定、項目 ID、項目版本及備份序號。預設只輸出狀態、類型及公開回執；在可信終端明示 `--show-fields` 才顯示私密欄位。讀回附件位元組到指定新檔時沿用 `recover`。

```powershell
python -B core/infra/local/versioned-files/files.py $deployment recover-record $ownerProfile $archive $pins $itemId $version $sequence
```
