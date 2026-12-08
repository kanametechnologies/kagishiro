# 本機整庫加密匯出與離線核對

單一 Owner 可用受信任設備將本機 Vault 的所有**目前有效項目**匯出到自己指定的新檔案。每筆保留 ID、當前版本、型別、全部標準／自訂欄位、附件關聯、檔名及內容。預覽會顯示略過的刪除標記數。歷史版本與已刪除項目另循備份還原流程取得。[SP06-09 Story](../../../docs/stories/sprint-06/sp06-09.md)

## 在 Owner 設備匯出

準備已啟動的 SP06 本機部署、原授權設備設定檔和 SP06-07 已配置的本機政策金鑰。含文件／附件的 Vault 須啟用 SP06-06 檔案入口。Windows 使用本機 NTFS 輸出位置，所在目錄須已存在並支援同目錄硬連結。既有輸出受到保護。Python 3.12、Node 22、cryptography 與 PyJWT 沿用原試用環境。[檔案入口](../../../core/infra/local/versioned-files/README.md) · [配置操作確認金鑰](../../../core/infra/local/manual-backup/README.md)

```powershell
$tool = 'clients/shared/vault-export'
$deploy = 'D:/Kagishiro/installation/deployment.json'
$device = 'D:/Kagishiro/owner.enc'
$policy = 'D:/Kagishiro/local-owner-policy/policy-key.wrapped.json'
$bundle = 'D:/OwnerExports/vault-01.kgx'
python -B "$tool/export.py" $deploy $device $policy $bundle
```

解鎖設備並登入後，預覽顯示格式、完整路徑、Vault、項目／附件數、各類筆數、刪除數、當前版本清冊摘要及設備公鑰指紋。從受信設備保留該公開指紋。確認範圍後再輸入這一次的原 Master Password。客戶端用該密碼解開原 enrollment 的 Vault key 並比對已解鎖的 Vault，再沿用 SP06-07 的政策鍵為本次操作簽章。操作意圖綁定部署來源、Vault、設備、範圍、版本及路徑，預覽預設有效 180 秒。本卡的匯出確認在受信任客戶端完成。資料讀取另經原 Gateway 驗 OIDC／MFA 及設備持有證明。

檔案經原 SP06-06 路由讀入記憶體，核對 ID、版號、槽位、AEAD、長度與內容摘要，再以匯出檔的金鑰加密。磁碟暫存只存密文或公開資料。簽章前及發布前都重新列舉並比對全庫版本、ID、密文摘要。途中若有提交或授權失效，程式中止並要求重新預覽。該比對以授權 Gateway 如實列出當前目錄及項目版本單調遞增為前提。離線匯出保留的是設備當時核對的內容與時點。需要證明是否又有新版時須另核對來源或受信歷史。

## 從一個檔案離線核對

將原始 `.kgx` 與獨立讀者 `archive.py` 交給自己的離線核對端。以事先從可信設備預覽取得的 **SPKI SHA-256** 交叉核對來源，輸入匯出時的 Master Password。讀者需要 Python 及 cryptography，不用原服務、設備私鑰、政策鍵或網路。公鑰指紋是公開的核對資料，可以與測試記錄分開保存。

```powershell
$trustedSigner = '<受信設備提供的 64 位十六進位 SPKI SHA-256>'
python -B "$tool/archive.py" $bundle --signer $trustedSigner
```

讀者先比對受信指紋、設備簽章及整檔完整性，才逐一驗證加密項目及所有附件。整份通過後，命令輸出項目、版本與逐欄／逐檔摘要。任何一筆失敗會終止，沒有部分清冊。受信任本機程式可用 `archive.inspect(path, password, trusted_signer)` 取得全部已驗欄位，或指定 `select_file=(item_id, slot)` 在全檔驗證後取得該附件的位元組。匯出檔本身提供離線猜測密碼的驗證條件。scrypt 成本與 Owner 密碼強度影響猜測成本。

## 格式與中斷重試

`kagishiro-encrypted-export-v1` 是版本化的單檔容器。公開頭記錄固定 scrypt 參數 N=32768、r=8、p=1、每次匯出新產生的 32 B 鹽、AES-256-GCM 及設備公鑰。加密目錄列出完整項目與附件關聯。檔名與業務欄位都在密文內，公開物件名只有序號，外部仍可觀察容器長度、物件數量和尺寸。每個加密成員的 nonce 固定為其唯一序號，金鑰由本次隨機鹽與密碼獨立衍生。AAD 綁定格式、頭摘要與序號。檔尾的 P-256 簽章驗證此前的全部位元組。

匯出器只在獲確認的位置寫資料。先在同目錄受鎖的保留名稱寫入、同步和驗讀，最後以不覆寫的硬連結發布到 Owner 選定路徑。空間不足或一般中斷會清理暫存。程序被強制終止時可能留下 `.kg-export-….partial`，公開讀者會拒絕開啟。重新預覽、確認同一輸出路徑時會回收該位置的暫存並重做。輸出於連結發布前不可見。若程序在連結成功後失去回覆，可先用獨立讀者核對已發布檔。保留它或改選新檔名。

## 重跑本卡

從儲存庫根目錄用下列指令建立新的本機 Rancher 專案。需預留數 GiB 的測試空間。測試包含 100 MiB 合成附件。驗收器在專用工作區內建立測資，結束後清除本輪 Rancher 服務／卷。加密輸出及受損測試副本留在忽略追蹤的本機操作目錄，只有指定位置的去敏 JSON 適合用作證據。

```powershell
python -B "$tool/acceptance.py" .trial/sp06-09-repeat.json
```
