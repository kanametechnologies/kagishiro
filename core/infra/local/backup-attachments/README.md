# 本機合成附件與版本材料

SP04-08 供 Owner 在本機 Rancher 測試可攜附件格式。從儲存庫根目錄執行，驗收器會使用已載入的 Sprint 04 映像，為本輪建立新專案與卷。

```powershell
python -B core/infra/local/backup-attachments/verify.py docs/reports/sp04-08/my-local-run.json
```

輸出路徑須尚未存在。每輪新增及修改無附件、空檔、1、10、25、100 MiB 六組，並對同一 item 執行移除與錯版測試。原檔在產生時獨立計算長度與 SHA-256；讀回端只取得測試解鎖材料與指定版本，自行串流解密並計算比對值。程序會暫存合成檔案、密文與本輪解鎖材料，結束後清除整個測試專案及專屬卷。預留約 1 GiB 可用空間供單輪測試。

## 來源與目的地

1. 驗收用來源在獨立 volume 接受 Unix socket 的密文預傳。單一物件送畢、摘要相符、檔案及含它的目錄完成 fsync 後，才以 `objects/<密文 SHA-256>` 尋址。中斷的串流只會留下失敗回覆。
2. 驗收用來源收到儲存要求，核對附件大小、摘要定位、引用版號及完整檔案，再用 SP04-04 的 `ItemStore.write` 在同一 SQLite 交易寫入密文項目、事件及該版附件清單。來源的 Vault 身分是本輪專用單一預置資料；上傳與儲存透過專用 socket 卷授權。在此配置，來源檔案只由 append-only 介面管理，持久媒體的後續損壞可由搬運端及讀者驗出。
3. 依 `item_backup_feed.source_id/seq`、Vault、item 與版本讀 `item_versions.ciphertext`，並從 `attachment_version_materials(vault_result,item_id,version,refs_json,keywrap)` 讀材料。測試搬運端只有唯讀來源卷與 SP04-05 寫入角色。每個版本使用原 SP04-05 格式的 `item`、`keywrap` 和零至多個 `attachment` 參照。最後發布已簽署的固定版本。完整補傳工作由 SP04-07 與 INT2 另行驗收。
4. 獨立讀取容器僅持有 SP04-05 的讀取 socket 及其預置驗簽公鑰。它先核對指定清單簽章、部署、Vault、item、版號、物件摘要，再以合成客戶端提供的解鎖材料驗金鑰包裝、解密受保護的項目描述、核對每個附件並逐塊雜湊解密後的資料。只有所有材料都驗過才回報檔名、長度及摘要。來源和寫入端移除後，再用乾淨的驗收端重新讀回所有正常版本。

## 合成附件格式

- 以一個獨立密文物件保存一個檔案。原始長度為 N 時，密文為 `12-byte nonce || N ciphertext bytes || 16-byte GCM tag`。nonce 以本機安全隨機產生器為每次加密重新產生。附件 AES-256-GCM 金鑰由 32-byte Vault key 經 HKDF-SHA-256 衍生，salt 為空位元組，info 為 UTF-8 的 `kagishiro-backup-attachment-v1`，輸出 32 bytes。
- AAD 使用 SP04-05 `api.wire` 的排序、緊湊 UTF-8 JSON。欄位為 `kind="attachment"`、`source`、`vault`、`item`、整數 `version`、附件識別 `name`、整數 `revision=version`。名稱是清單中的不透明識別。空檔有 28 bytes 的密文；無附件則使用空集合。
- 測試用小型加密 item 綁定完整附件引用、顯示檔名、原長度及原摘要。讀者逐項比對已簽署的外層索引與已驗證的內層項目。即使有人提交有效簽章而把同一 item 的舊檔改標為新版，該版仍不能完成。此卡的合成 item 與金鑰包裝供量測；正式擴充套件及免插件頁的解鎖驗收見 SP04-06。
- 時間使用本機 Rancher VM 的 Linux 單調鐘，以整數奈秒記錄。初次提交以 SQLite `commit()` 前後區間夾定 T0。若提交後、寫入時界觀測前發生中斷，重送可查回原回執，時間會列未知。目的端以發布呼叫前及獨立驗簽實讀完成後保守夾定 T1，另列目的端發布回覆與完整讀回耗時。實傳為 HTTP body 位元組；控制 header、socket framing 與儲存裝置內部寫放大均獨立於這個計數。

[Story 與 AC](../../../../docs/stories/sprint-04/sp04-08.md) · [逐項驗收報告](../../../../docs/reports/sp04-08/README.md)
