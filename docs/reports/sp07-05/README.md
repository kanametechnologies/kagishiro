# SP07-05 驗收報告｜從管理後臺用 Master Password 登入並查看設備

**AC01–AC03 本機技術驗收通過，Owner 已接受報告。** 2026-12-10 在兩個空白部署，以 Chrome 158.0.8127.108 與 Rancher Desktop WSL Distribution 29.1.3 獨立執行；每輪均保留 14 張實際 Chrome 截圖，結束後專案的容器、卷及網路剩餘數均為 0。正式輪為 `kg-sp0705-5d71dec6a2db`，複跑為 `kg-sp0705-91337c6db06c`。[正式輪原始證據](./acceptance.json) · [複跑原始證據](./repeat.json)

**這張 story 在做什麼**　單一 Owner 從安裝器給的本機網址進入管理後臺，在已授權的 Chrome 插件確認登入用途、部署與 Vault，輸入原 Master Password 並完成本機 MFA。原管理頁顯示自己的設備，可重新讀取或登出。交付包括管理頁、可信確認頁、首機簽署管理公鑰的設定流程，以及啟用和操作指引。這張卡為 3 SP。[原 Story Card](../../stories/sprint-07/sp07-05.md) · [Owner 操作指引](../../../core/infra/local/management-web/README.md)

| 驗收範圍 | 本輪配置 |
|---|---|
| 後端 | Windows 的本機 Rancher Desktop。從空白部署開始，以安裝端授權真實 Chrome 首機，使用原部署、資料庫、公鑰與 SP07-01 管理 API。 |
| 瀏覽器與身分 | 兩個獨立的 Google Chrome 專用設定檔，僅信任測試部署的 CA；開啟 Chrome 原生憑證觀測。使用安裝器給的 HTTPS 回環網址。首機使用「逐次使用」檔位，Owner 碼與日常 MFA 均由本機測試身分服務提供。 |
| 時限與取證 | 管理 API 實際簽發的挑戰有效 60 秒，會話最長 900 秒。測試入口可將管理時鐘推進至指定秒，瀏覽器、TLS、憑證核對、設備簽章、會話檢查與資料庫均使用實作。測試入口與觀測器只掛載在驗收專案。 |
| 對應 | F05、F08–F10、F20，S01、S02、S04，E01、E03、E06、E08。 |

## AC01　從安裝網址到真實設備清單

> 從安裝器給的管理網址進入，未登入只見登入入口。啟動登入後在可信插件頁核對部署、用途並輸入正確 Master Password；依現行檔位完成所需本機 MFA 後，原頁顯示 Owner、部署／Vault 識別、目前設備及其狀態，與後端設備目錄逐項相符。全程無需貼權杖或從終端複製會話。

安裝器核對首機親自簽署的公開檔後輸出管理網址。未登入的頁面沒有密碼輸入框、設備或識別資訊。點登入後，由插件開啟自己的可信分頁，核對本機憑證、用途與部署，再輸入密碼、本機 Owner 碼與日常 MFA。原管理頁經自己的分頁證明承接會話，顯示 Owner、部署、Vault 及帶有「目前設備」標記的首機。自動化只在可信分頁輸入合成密碼與因素，登入過程未搬移會話權杖。[登入前](./screens/01-signed-out.png) · [可信確認頁](./screens/02-trusted-confirmation.png) · [登入後的設備目錄](./screens/03-device-directory.png)

**實測判定｜通過。** 每輪登入前 0 筆、登入後 1 筆。畫面上的設備指紋、名稱 `Owner`、類別 `local-test` 及狀態 `active`，逐欄核對同一部署 SQLite 的實際值；目前設備與首機指紋一致。Owner、部署與 Vault 亦逐欄相符。兩輪使用各自獨立的設備鍵及 Vault。[正式輪的 AC01](./acceptance.json) · [複跑的 AC01](./repeat.json)

## AC02　登入失敗與隔離

> 錯密碼、取消、挑戰逾期或在另一個未發起流程的瀏覽器承接回覆，均看不到管理資料。未登入直接開受保護頁或查管理 API，資料交付為 0。保留畫面及後端回執，核對管理頁、註冊 Portal、API 與日誌均沒有收到 Master Password。

| 操作 | 檢查的結果 | 畫面 |
|---|---|---|
| 輸入錯誤 Master Password | 可信頁顯示無法確認；原管理頁的範圍與設備列為空。 | [密碼錯誤](./screens/06-wrong-password.png) |
| 在可信頁取消 | 原管理頁返回登入狀態，資料列為零。 | [取消](./screens/07-cancelled.png) |
| 已合法簽署，但確認抵達時挑戰剛好滿 60 秒 | 後端拒絕確認，原頁仍無管理資料。 | [挑戰逾期](./screens/08-expired-challenge.png) |
| 已確認的回覆由另一設定檔承接 | 另一個瀏覽器持有自己有效的待登入請求，使用原請求 ID 仍無法領取會話，查目錄亦被拒絕。 | [另一設定檔](./screens/09-other-profile.png) |
| 未登入直開設備頁、直查 API | 受保護頁回 303 並進入公開登入畫面，獨立設備 API 請求回 403，交付 0 筆設備。 | [直接開啟](./screens/10-protected-deep-link.png) |

**實測判定｜通過。** 兩輪的五個案例均交付 0 筆設備。在 Gateway 的 TLS 終止端，掃描管理頁、註冊 Portal 及 API 的 HTTP 標頭與內文。正式輪共 123 個請求，入站 95,172 bytes、出站 99,170 bytes；複跑共 124 個請求，入站 95,245 bytes、出站 99,459 bytes。兩輪對正確與錯誤合成 Master Password 的標記命中均為 0；五個服務各輪合計 511 bytes 的容器日誌亦為 0。回執只保存路徑、狀態、位元組數與命中數。[正式輪的 AC02、wire 與 logs](./acceptance.json) · [複跑的 AC02、wire 與 logs](./repeat.json) · [觀測器](../../../core/infra/local/chrome-files/acceptance/wire_probe.py)

## AC03　登出、到期與管理權限

> 登入後登出及到期各跑一次。用上一頁、重新整理與原會話重查清單都無法取回設備資料。單憑管理會話呼叫 item 資料 API 或替代一次敏感操作確認均被拒，交付的 item 密文及執行的敏感操作皆為 0。留存各狀態的畫面及獨立請求判定。

| 操作 | 檢查的結果 | 畫面 |
|---|---|---|
| 登出後按上一頁、重整，重送原 cookie 與同一分頁證明 | 設備與識別資訊立即清空；原憑證重查被拒。 | [登出](./screens/04-logged-out.png) · [上一頁](./screens/05-logout-back.png) · [重新整理](./screens/05-logout-reload.png) |
| 會話第 899 秒與第 900 秒重查，接著按上一頁並重整 | 第 899 秒仍可讀，本次會話到期即被拒；送回原 cookie 與分頁證明也無法取得資料。 | [到期](./screens/11-session-expired.png) · [上一頁](./screens/12-expiry-back.png) · [重新整理](./screens/12-expiry-reload.png) |
| 只以管理會話呼叫已存在的加密 item | 已授權設備先寫入並實際讀回相同 v1 密文。管理頁另行讀取同一 item，收到拒絕，交付密文為 0。 | JSON 的 `AC03.itemExists` 及 `itemWithManagementOnly` |
| 嘗試以管理會話撤銷設備 | 管理會話無法準備撤銷。即使另行取得本機 Portal 會話與有效的撤銷挑戰，以管理憑證代替設備簽章仍失敗。資料庫中的撤銷事件為 0，首機仍為有效。 | JSON 的 `AC03.revokeWithManagementOnly`、`revokeConfirmation`、`revokeEffects` |

**實測判定｜通過。** 每輪以 Chrome 的真實網路事件記下該分頁成功查詢時的證明，再用獨立 TLS 客戶端重送原 cookie 及分頁證明。登出後、到期後均回 403。正式輪的後端時鐘回執確認三次請求皆命中同一有效分頁綁定，剩餘 1 秒時回 200，剩餘 0 秒時由瀏覽器和獨立客戶端各得到 403。所有拒絕的 item 呼叫交付密文 0，撤銷事件 0。[後端邊界時鐘回執](./clock-boundaries.ndjson) · [正式輪的 AC03 與 HTTP 回執](./acceptance.json) · [複跑的 AC03](./repeat.json)

另外實測從已登入頁導向另一個文件再返回，兩輪都回到空的登入畫面。這兩輪 Chrome 的 `pageshow.persisted` 結果均為 `false`；實際從 BFCache 還原且 `persisted=true` 的實機個案仍待取證。管理頁在文件離開和歷史返回時清除設備節點，分頁重新顯示時須向後端重新查詢。[兩輪記錄中的 AC03.crossDocumentBack](./acceptance.json) · [頁面生命週期處理](../../../core/infra/local/management-web/web/page.js)

## 重跑與交付邊界

從儲存庫根目錄執行。沿用 SP07-04 已備妥的本機 authority 工具，參數 `--binaries` 可指定其目錄。腳本為每輪產生獨立設定檔、專案名稱、回環連接埠及卷；收尾核對專案資源數。輸出應選用新檔名與空白截圖目錄。

```powershell
python -Bu core/infra/local/management-web/acceptance/run.py .trial/management-check.json --screens .trial/management-images
python -B core/infra/local/management-web/acceptance/review.py .trial/management-check.json --screens .trial/management-images
```

管理頁與可信插件頁可沿用至 macOS 安裝包。macOS 實機仍需核對專用 Chrome 設定檔、CA 信任、切換至插件、回到原管理頁及登出。這份報告記錄由 Codex 操作的本機自動化驗收。[測試程式](../../../core/infra/local/management-web/acceptance/run.py) · [離線核對工具](../../../core/infra/local/management-web/acceptance/review.py)
