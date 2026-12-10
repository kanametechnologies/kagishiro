# Chrome 私有 item 格式

這個模組供已授權、已解鎖的可信客戶端使用。呼叫端提供已核對的 envelope、獨立取得的 scope（deployment、owner、vault、vaultGeneration）及不可匯出的 HKDF CryptoKey。讀者以指定的 item ID、整數版本驗記錄外層摘要、內層上下文與 AES-GCM，再決定可用的操作。

| 解密後的記錄 | `readItem` 的回傳 | 一般編輯器 |
| --- | --- | --- |
| 舊版五元素 login 陣列 | `edit`，標準化為 login 的四個欄位 | 修改時升至相同 ID 的下一版及現行格式 |
| 現行 login、secure-note | `edit`，附完整的私有 record | 僅替換指定標準欄位，保留其餘欄位及全部自訂欄位 |
| document 或已知類型帶有合法的附件引用（含非文件的空附件清單） | `attachment`，含 ID 與版本 | 交由有附件能力的入口依 ID、版本重新驗讀 |
| 精確的刪除標記 | `hidden` | 排除於一般選取 |
| 其他已知無附件類型或未知型別 | `unsupported` | 顯示不支援 |
| 錯誤部署、ID、版本、摘要、標籤或無效資料形狀 | 拒絕或驗證錯誤 | 停止顯示及寫入 |

入口為 `readItem(session, {id, version}, row)` 及 `updateFields(session, {id, version}, row, changes, submit)`。row 為版本讀取回執，包含 id、version、ciphertext（Base64）與 ciphertextSha256。呼叫端先取得真實部署授權；傳入明確選取的 item ID 與版本。更新會重驗原始密文、判定能力、檢查欄位，再交付一次 `submit(id, mutation)`。該回呼須經既有受保護的寫入入口，並回傳其已提交回執。遇到衝突或未確認回覆時依原 mutation 的操作 ID 查詢，不再按舊資料另造新版本。回執中的 ID、版本、操作 ID 與密文摘要須符合本次更新。

包裝插件時保留 `chrome-item-format/item.js` 與 `first-enrollment-lab/vault.js` 的相對目錄。由可信產品介面負責鎖定與拒絕失效會話。本卡的測試頁及合成金鑰僅供互通驗收。

從儲存庫根目錄執行，可離線複核兩輪紀錄，或在本機 Rancher（Moby、已有 Sprint 06 固定映像）與 Chrome 執行新輪。重跑使用一次性回環埠與獨立 Chrome 測試設定檔，產物路徑須為新檔案。

```powershell
python -B docs/reports/sp07-03/review.py
python -Bu clients/shared/chrome-item-format/acceptance/run.py .trial/sp07-03-repeat.json
```

[原 Story](../../../docs/stories/sprint-07/sp07-03.md) · [逐條驗收結果](../../../docs/reports/sp07-03/README.md)
