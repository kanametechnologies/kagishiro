# SP07-03　Chrome 與既有客戶端的 item 格式互通驗收

**3/3 條 AC 本機通過，Owner 已接受本報告。** 每輪均以真實 Chrome 讀取 10 筆混合庫向量，4 筆可編輯資料各寫入一個 v2，6 筆受保護資料收到的覆寫請求合計為 0。5 個錯置或完整性案例均無明文交付。兩輪使用不同的 Rancher 容器、回環埠與 Chrome 設定檔。[正式輪](./acceptance.json) · [獨立複跑](./reviewer.json)

**Story 內容（2 SP）**　作為已有資料的 Owner，我要新版 Chrome 能讀懂既有登入項目，更新時保留原有欄位，遇到尚不支援的項目也不會毀損資料。交付瀏覽器格式適配、能力表與雙向比對測資。[原 Story Card](../../stories/sprint-07/sp07-03.md) · [操作入口及能力表](../../../clients/shared/chrome-item-format/README.md)

| 操作者與完成時間（UTC+8） | 環境 | 回環及產物 |
| --- | --- | --- |
| SP07-03 實作者，2026-12-10 18:54:06 | Windows、已安裝 Chrome 158.0.8127.108（headless）、Rancher Desktop WSL／Moby 29.1.3 | `kg-sp0703-59bdbece9797`、127.0.0.1:32768，[正式輪原始回執](./acceptance.json) |
| 整合負責人獨立重跑，2026-12-10 18:54:40 | 同版 Chrome、引擎與固定映像，新的專用設定檔 | `kg-sp0703-7e9f95c74bb6`、127.0.0.1:32769，[獨立輪原始回執](./reviewer.json) |

兩輪均用公開合成向量 `sp07-03-format-v1`。瀏覽器載入交付的 JavaScript 模組，依固定合成 scope 派生加解密上下文。獨立實作使用容器內原有的 SP06 Python `Client.write`、`Items._write`、`open_record` 與 SP04 SQLite 條件寫入。測試服務在回環 HTTP 記錄實際 PUT，設備／Owner 身分是測試替身。受保護 HTTPS Gateway、插件載入與線上操作畫面分別由 02、04、06 驗收。本輪測量格式層，不延伸作為管理登入或真實註冊證據。[Python 測資及參考讀者](../../../clients/shared/chrome-item-format/acceptance/vectors.py) · [伺服器計數與比對](../../../clients/shared/chrome-item-format/acceptance/server.py)

## AC01　雙向讀取版本與明文欄位｜通過

> 以同一套固定的合成金鑰與上下文，Chrome 端讀取既有實作寫出的舊版登入及現行登入／安全筆記；既有讀者讀取 Chrome 寫出的新版。逐筆比對 ID、版本、全部欄位與自訂欄位，含 Unicode、多行、空值及兩筆同名項目，結果全符。

**實測結果。** 每輪由 Python 建立 v1，Chrome 實讀，再用 Chrome 更新及重新拉取 v2，Python 獨立解密 v2 並與預期完整物件比較。下列 4/4 筆的 ID、版本及逐欄 SHA-256 全符。兩筆同名登入使用不同 ID，測資含合成中文字、emoji、組合音標、空字串、CRLF 及 LF。

| 測資（ID 末碼） | 標準／自訂欄位數 | 本輪唯一修改的欄位 |
| --- | ---: | --- |
| 舊版 login（01） | 4／0 | username |
| 現行同名 login（02） | 5／3 | password 更新為空字串 |
| secure-note（03） | 2／2 | text，含換行 |
| 長 secure-note（04） | 2／1 | title，128,000 個 ASCII 字元的正文未變 |

**證據。** 各輪 `positive[0..3]` 收錄 `expectedV1/V2`、Chrome 的 `fieldsRead/fieldsReread`、`pythonReadV2`、版本列與寫入回執。兩份檔案都附前三筆的六個公開合成密文包，可在離線狀態以 SP06 讀者重新解密逐欄比對。長筆記保留各欄與密文摘要。[正式輪](./acceptance.json) · [複核程式](./review.py)

## AC02　保留其他欄位及受保護版本｜通過

> 修改舊版登入時只產生下一版；修改現行登入或筆記的一個欄位時，未選欄位與自訂欄位逐一相同。對含附件、已刪除標記與未知型別，依能力表分別進入附件入口、隱藏或顯示不支援，通用編輯器發出的覆寫請求數為 0。

**實測結果。** 每筆可編輯資料在 SQLite 的版本列皆為 [1, 2]。原有 v1 的密文摘要維持相同，HTTP 端各收到 1 次 PUT，各回執的操作 ID 只用一次。v2 解密後只改了表中指定的一個欄位，6 個自訂欄位全部保留，包括空值及名稱為 `__proto__`、`constructor` 的字串欄位。

| 受保護測資 | Chrome 實際判定 | 每輪 HTTP PUT／最終版本 |
| --- | --- | --- |
| 文件、帶檔證件、帶空附件陣列的登入 | 三筆皆導向附件入口 | 各 0 次／v1 |
| 刪除標記 | 隱藏 | 0 次／v1 |
| 未知的未來型別、現行一般編輯器未支援的地址 | 兩筆皆顯示不支援 | 各 0 次／v1 |

**證據。** 每項先讀，再用一般更新入口實際嘗試改標題。兩輪 `positive[4..9]` 的 `chrome.refusal`、`serverPutRequests` 及 `versions` 分別提供瀏覽器決策、服務端計數及唯讀版本佐證。[正式輪](./acceptance.json) · [獨立輪](./reviewer.json)

## AC03　錯誤上下文與完整性驗證｜通過

> 以另一個 Vault、錯誤的 item ID 或版本及完整性不符的合成輸入逐案開啟既有密文，交付明文與可儲存結果均為 0。保存向量版本、兩個實作的預期及實際摘要與拒絕原因。

| 合成輸入 | Chrome 實際拒絕原因 | SP06 Python 的獨立拒絕原因 |
| --- | --- | --- |
| 相同測試金鑰，Vault 識別不同 | OperationError | InvalidTag |
| 預期 item ID 或版本不同（各一案） | record-context | item context mismatch |
| GCM 標籤變動，外層摘要已依該包重算 | OperationError | InvalidTag |
| 密文未變而外層摘要錯誤 | ciphertext-digest | ciphertext-digest |

**實測結果與證據。** 每輪各 5 次讀取及 5 次更新嘗試，Chrome 交付明文、回傳可儲存結果及呼叫寫入入口均為 0。所有資料的新版本總數仍是正向案例的 4 筆。兩輪的 `negative` 附向量名稱、包摘要、讀寫拒絕原因與計數。複核器能從正式輪與獨立輪的合成密文，重建這五種輸入，再驗證 Python 的拒絕原因及證據摘要。[正式輪](./acceptance.json) · [獨立輪](./reviewer.json)

## 獨立重跑及交接

需求對應 F04、F10–F12，安全要求 S02–S04，證據 E01、E08、E09。用下列第一行離線核對兩輪、來源指紋及合成封包；第二行另建本機測試。各輪固定映像為 `sha256:ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b`，完成後該輪剩餘容器為 0。[執行器](../../../clients/shared/chrome-item-format/acceptance/run.py)

```powershell
python -B docs/reports/sp07-03/review.py
python -Bu clients/shared/chrome-item-format/acceptance/run.py .trial/sp07-03-repeat.json
```

型別適配、能力表及這批測資可供後續 Mac Chrome 套件沿用，Mac 的安裝、插件及 Owner 人工驗收另行取證。
