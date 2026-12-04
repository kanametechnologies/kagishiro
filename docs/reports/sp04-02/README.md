# SP04-02 驗收報告｜經核准入口保存、更新與拉取有版本的密文

**3 SP。AC01、AC02、AC03 本地通過，Owner 已於 2026-12-05 接受。**

**這張 Story 在做什麼**　已授權設備可把自行加密的登入項目保存到單一 Owner 的 Vault、依前版修改，並從入口拉回同一版本的密文。若儲存成功後斷線，可以重送原操作並取回先前回執。若兩筆編輯從同一前版出發，落敗的一方能辨認版本衝突。[已接受的 Story Card](../../stories/sprint-04/sp04-02.md)

2026-12-03 在 Windows 11 build 26100、Python 3.12.10、SQLite 3.49.1 完成正式輪及獨立重跑。每輪從空白資料庫開始，以 SP03 的受信管理端、測試 Owner 登入及 MFA、設備簽章與持久提交建立首機。初始化包裝內為空目錄，項目版本表初始為零筆。每輪新建簽發金鑰、設備、TLS 測試憑證、Vault Key、項目 ID 與合成帳密，完成 18 筆項目 HTTPS 操作。兩輪的程式及 Story 摘要相同。調整模組匯入及時間量測前的試跑另有[初版紀錄](run-01.json)。[正式紀錄](run-02.json) · [獨立重跑](reviewer-01.json)

## AC01　建立 v1、更新為 v2，逐版拉回提交的密文

> 從空 Vault 建立一筆自選合成項目，取得項目 ID、v1 及耐久提交回執。以 v1 為前版送入另一份密文，取回同一 ID 的 v2。分別在兩次提交之後經入口拉取，所得版本與密文字節各自符合當次提交。業務欄位已在客戶端加密。

**實測通過。** 每輪先查詢剛產生的項目 ID，收到 404。測試客戶端把當場生成的標題、網站、帳號、密碼以 AES-256-GCM 加密，把部署、Vault、項目 ID、版本綁入驗證資料。先保存 v1，再於同一 ID 修改密碼保存 v2。兩次 PUT 均取得 200、操作 ID、版本與密文摘要，兩次 GET 回傳的密文均逐位元組等於該次提交，在客戶端解密後四個欄位全數符合獨立輸入。每次操作後另開唯讀 SQLite 連線核對，實際檔案內未發現兩個測試密碼標記。

| 正式輪項目 ID | 階段 | 前版 → 讀回版 | 儲存與取回的密文 SHA-256 |
| --- | --- | --- | --- |
| `70991236-4a66-4413-a050-ce332b6e882d` | 建立與拉取 | 不存在 → 1 | `2ab9841a60c13f8b269b4fc642efd045068af3fb83514fd736032ce28065b622` |
| 同一項目 | 修改與拉取 | 1 → 2 | `64068c4b8fafecf2475b58efbb00c9040170f2adac16bfe1c31f6bef85b52dc4` |

**證據位置**　兩份 JSON 的 `enrollment`、`initialItemVersions`、`cases` 中的 `empty`、`create`、`read-v1`、`update`、`read-v2`。以 `sent`、`response`、`storage` 比對操作與摘要，以 `clientComparison` 比對取回位元組及本地四欄明文。[正式輪](run-02.json) · [獨立輪](reviewer-01.json)

## AC02　回覆遺失、原操作重送、操作 ID 誤用與同前版競爭

> 模擬成功回覆遺失，同一設備以相同操作 ID 重送相同內容，回到原結果，只產生一個版本。以同一操作 ID 改送不同內容必須拒絕。另以不同操作 ID 同時從同一前版送入兩份更新，恰有一筆提交，落敗方得到可識別的版本衝突，重新拉取只讀到勝出的內容。

**實測通過。** 以 v2 為前版儲存修改值，在 SQLite COMMIT 完成之後、HTTP 回應標頭送出之前關閉連線。客戶端收到零份回覆，獨立連線已看見 v3。相同操作重送兩次，兩份 200 回執均與原交易的項目、操作、版本及摘要一致，仍只有三版。以此操作 ID 改送另一份密文得到 409 `operation-id-reused`，版本與摘要維持原值。

每輪以兩個不同操作 ID 同時從 v3 更新。外部測試連線暫持 SQLite 寫鎖，直到兩條不同請求執行緒都已進入 `BEGIN IMMEDIATE` 才釋放。每輪恰有一個 200 和一個 409 `version-conflict`。正式輪由第一個請求取得 v4，獨立重跑由第二個請求取得 v4。再拉取時，密文與解密後業務內容皆屬於當輪勝方，持久清冊恰有 v1 至 v4。

**證據位置**　`lose-reply` 的 `responseReceived` 與 `storage`、`retry`、`repeat-receipt`、`altered-retry`。競爭可查 `race.attempts` 的兩個執行緒與抵達時間、`race.releaseNs`、兩筆 `race-0`／`race-1` 結果及 `race-winner` 讀回。[正式輪](run-02.json) · [獨立輪](reviewer-01.json)

## AC03　會話失效或設備未獲授權時拒絕讀寫

> 以同一成功基線逐一移除有效 Owner 會話、改用未獲授權設備，分別重做讀取與寫入。兩組的密文交付與成功提交皆為零，持久版本和摘要維持原值。恢復合法會話與設備後能經原入口讀回該版。

**實測通過。** 每輪從成功讀回 v4 的狀態開始。第一組保留原設備及權杖，只讓權威會話過期。第二組恢復有效會話及原權杖，改由另一把新產生且未登錄的設備鍵對同一次請求簽署 DPoP。兩輪的結果相同。

| 唯一變更 | GET／PUT 的最早拒絕點 | 測試客戶端密文收件 | 新增持久版本 |
| --- | --- | ---: | ---: |
| Owner 會話過期 | 入口 403 `expired-session` | 0 | 0 |
| 同一會話搭配未登錄設備 | 入口 403 `session-device-binding` | 0 | 0 |
| 每項恢復後各做一次合法 GET | 入口放行並讀回 v4 | 各 1 | 0 |

**證據位置**　`expired-GET`、`expired-PUT`、`unregistered-GET`、`unregistered-PUT` 的 `decisions`、`ciphertextReceived` 與操作後 `storage`。將四個完整版本及其摘要與 `finalVersions` 比對，結果一致。兩個恢復對照在 `session-restored` 和 `device-restored`。[正式輪](run-02.json) · [獨立輪](reviewer-01.json)

## 介面、重跑與證據範圍

本機 HTTPS 入口從 SP03 已核准的 Owner／設備一次性授權簽發項目用途的 DPoP 權杖。入口檢查來源、綁定的方法與網址、會話、MFA 及設備。資料服務在入口程序內執行，SQLite 經本機檔案存取。進入儲存交易時再次檢查會話，並比對 SQLite 中的部署、Owner、Vault 與已提交設備公鑰。每次成功寫入以同一筆 SQLite 交易保存版本、密文與可重建回執的欄位，採 `synchronous=FULL`。本卡涵蓋 F03、F04、F08、F09、S01–S03 與 B2–B5 的這條本地路徑，交 E01／E03／E09 單卡證據。[入口與身分驗證](../../../core/server/items/entrypoint.py) · [持久儲存](../../../core/server/items/store.py)

| 介面 | 單卡契約 |
| --- | --- |
| `PUT /items/{id}` | JSON 含 `operationId`、`expectedVersion` 與 `ciphertext`。建立時前版填 null，更新時填正整數。密文為標準含填充 base64，這個登入項目配置接受最多 256 KiB 的不透明密文字節。項目與操作 ID 各允許 1–128 個英數字、底線或連字號。 |
| 成功回執 | HTTP 200，含 `id`、`version`、`operationId`、`ciphertextSha256`。摘要對應 base64 解碼後的字節。相同操作重送返回相同回執。 |
| `GET /items/{id}` | HTTP 200，含 `id`、`version`、`ciphertext`、`ciphertextSha256`。存取拒絕回 403，版本或操作衝突回 409，項目不存在回 404，錯誤代號在 `error` 欄。 |

從儲存庫根目錄執行，指定尚不存在的輸出檔。測試僅使用本機回環位址，資料庫、TLS CA 及測試會話在該輪結束後清理。完整 Rancher 部署及實際瀏覽器操作由 SP04-INT1 在 Owner 放行後取證。[單卡驗收器](../../../core/server/items/verify.py)

```powershell
python -B core/server/items/verify.py docs/reports/sp04-02/local-review.json
```
