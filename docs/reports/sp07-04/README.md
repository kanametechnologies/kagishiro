# SP07-04 驗收報告｜Chrome 首機註冊與加入既有 Vault

**5 SP，AC01–AC03 本機技術驗收通過，Owner 已接受本報告。** 甲能在空白部署成為唯一首機；另一套已有 v1 的 SP06 部署，由原設備批准新的 Chrome 乙。乙重新登入後從 Gateway 取得與原設備相同的 v1。本輪的設備數分部署計算。[原 Story Card](../../stories/sprint-07/sp07-04.md)

**這張 story 在做什麼。** 作為單一 Owner，我要指定哪一個 Chrome 設定檔成為首機，也能把新設定檔加入自己已有資料的 Vault。交付包含安裝端一次性首機授權、可信插件設備頁、原 SP06 設備的批准與加密交付工具，以及重開後以原設備金鑰讀回的流程。[Owner 操作指引](../../../core/infra/local/chrome-devices/README.md)

| 驗收配置 | 實際環境與取證方式 |
|---|---|
| 後端 | Windows 上的 Rancher Desktop WSL Distribution，Moby 29.1.3。每輪從兩個空白專案開始，使用 SP06 固定映像。一個專案供甲首機註冊，另一個先以原 SP06 客戶端完成首機註冊並寫入一筆合成登入 item。 |
| Chrome | Google Chrome 158.0.8127.108，以本機 DevTools 操作實際未封裝插件。每輪三個獨立使用者資料目錄，各自信任其安裝 CA，開啟 `WebRequestSecurityInfo` 並保留 Chrome 正常 TLS 驗證。 |
| 身分與資料 | OPAQUE 在本機驗證原密碼；簡訊與 Email 各用獨立 Rancher 測試收件器。舊設備使用自己的加密設定檔及簽署金鑰。重新登入使用「逐次使用」檔位，讀回的四個合成欄位在客戶端取摘要。 |
| 操作者與證據 | Codex 自動化技術驗收，2026-12-10。正式輪與另起專案的複跑分別保存原始 JSON，含運行時間、設備指紋、來源、版本、容器映像及插件摘要。獨立人工見證另列。 [正式輪](./acceptance.json) · [複跑](./repeat.json) |

## AC01　空白部署的唯一首機

> 於空白部署，由本機安裝端核對 Owner 與甲的公鑰並授予一次性首機權。甲在可信端設定 Master Password 並完成註冊。確認有效首機為 1，已消耗的首次授權再提交會被拒絕。中斷重試或重新開啟插件後，原設備與 Vault 識別維持一致，公開管理入口無法自行認領首機。

**實測與判定｜通過。** 安裝端分別拒絕錯誤 Owner 與錯誤指紋。提交正確資料與本機 Owner／MFA 驗證後，只有私有安裝 socket 可簽發首機授權；三個公開入口的認領請求均回 HTTP 403。甲在插件設定 Master Password 後，測試在送出最後提交前中斷網路請求，當下資料庫仍為 0 個 Vault。完整關閉 Chrome，再以同一設定檔、密碼與同一份有效授權續辦成功。資料庫的 Owner、Vault、首機、授權消耗各 1 筆。重用該授權回 HTTP 403。再次重開登入仍為原指紋、原 Vault。

**證據。** `AC01.interruptedBeforeCommit` 記錄中斷時的 UI 回應與資料庫；`committed`、`ledger.linked` 以同一請求串起提交、設備與消耗；`publicRejected`、`replay` 及 `AC03.firstReopen` 可核對三個拒絕入口、重放與重開結果。[逐案原始回執](./acceptance.json) · [首機授權與 Gateway](../../../core/infra/local/chrome-devices/service.py)

## AC02　新 Chrome 讀回原 SP06 的 v1

> 於既有 SP06 Vault，用全新 Chrome 乙輸入原 Master Password，完成本機簡訊與 Email，再由原授權設備核對本次請求與指紋並批准。乙以自己的金鑰讀回既有 v1。逐案驗錯密碼、缺一通道、舊機未批准及指紋不符，乙取得的內容均為 0；目錄及來源資料證明沒有另建 Vault 或注入已配對資料。

**實測與判定｜通過。** 原 SP06 客戶端透過既有 Gateway 寫入 v1 並先讀回確認。乙從乾淨 Chrome 產生自己的不可匯出簽署鍵與收件鍵。舊設備核對請求與兩個指紋、明確批准並加密交付後，乙取得完成事件，再用自己的設備證明讀取 v1。原寫入回執與乙讀取結果在 item ID、版本及密文 SHA-256 上逐項相符；乙解密後的四個欄位摘要也與原測資相符。

| 拒絕測項 | 實測結果 | 原始證據欄位 |
|---|---|---|
| 輸入錯誤 Master Password | 密碼證明失敗 | `AC02.wrongPassword` |
| 只有 Email | 提交待批准請求遭拒，該請求隨後取消 | `AC02.only-email` |
| 只有簡訊 | 提交遭拒，同一請求補驗 Email 後才可送審 | `AC02.only-sms` |
| 雙通道已通過，舊機尚未批准 | 無法領取加密金鑰 | `AC02.awaitingApproval` |
| 核對到不同的設備指紋 | 舊設備拒絕交付；送至後端的已簽署錯配決定也回 403 | `AC02.wrongFingerprint` |

每個拒絕測項均另以乙的真實設備鍵和本機身分嘗試開會話及讀取原 item，兩個入口均回 HTTP 403，取得 0 筆內容。配對前、批准前與完成後的來源、Vault、v1 寫入操作 ID 相同。設備目錄從 1 台到 2 台，新增的唯一配對列對應舊機批准的請求及真實領取事件。[五案與前後資料庫快照](./acceptance.json) · [獨立重新建庫的對照](./repeat.json) · [原設備批准程式](../../../core/infra/local/chrome-devices/sponsor.py)

## AC03　原設定檔重開與乾淨設定檔隔離

> 完全關閉後以原 Chrome 設定檔重開，按既定檔位重新驗證後仍是原設備。用另一乾淨設定檔僅載入相同套件及公開描述，不會取得原設備權利。附註冊／配對回執、兩個公鑰指紋、設備數及前後來源識別。

**實測與判定｜通過。** 驗收器結束 Chrome 程序再啟動。原乙設定檔仍持有同一對簽署／收件公鑰；錯誤密碼無法讀取，輸入原密碼並完成新一輪本機 Owner／MFA 驗證後，讀回的 v1 與關閉前相同。第三個乾淨設定檔載入與乙相同路徑的套件與描述，取得另一把設備鍵。即使提供有效的本機身分因素，該設定檔仍無法開啟設備會話或讀取 item，目錄維持 2 台。

| 正式輪關聯資料 | 值 |
|---|---|
| 空白部署的首機註冊請求 | `26540902fc83607bdbf21405` |
| 既有 SP06 部署原設備的簽署指紋 | `Qnwz5MKbMfd---wqKfwzBi__2knhC9RVIVD7dKoHLG8` |
| 新 Chrome 乙的簽署指紋 | `u8ewzGqYKlmV7cnXBSEACHeK34Fs_HaTqamRXP1Z20g` |
| 新 Chrome 乙的收件指紋 | `da-2IkGX7ANOyX6n8w-j7wYT-Z9HZp2JLx37Cg5zyOw` |
| 舊設備批准編號 → 乙領取完成事件 | `2024665f43887c8a0756c9c5dbcb65d5` → `f89f29156426beacab80c947201e02bc` |
| 配對前後的 SP06 來源與 Vault | `32d38bde50de704cc21cb95f8ba5c0e4`、`vault-636d3fab41cbfe234bc7a0da` |

**證據。** `AC03.originalB`、`readAfterNewLogin`、`cleanProfile`、`sameBuildUnregistered` 及 `finalDatabase` 可核對重開後與新設定檔的差異；兩輪各自記錄完整指紋及來源識別。[正式輪回執](./acceptance.json) · [複跑回執](./repeat.json)

## 複驗與待驗

從儲存庫根目錄執行。第一行離線核對證據關聯與實作摘要；其餘兩行會使用新專案、新卷與新 Chrome 設定檔重新實測，證據輸出須為新檔。收件解密與重新包裝由 Chrome 執行，測試會等候實際 DOM 回執。完成後清理該輪 Rancher 資源。[驗收驅動](../../../clients/chrome-plugin/tests/devices.py) · [離線複核器](./review.py)

```powershell
python -B docs/reports/sp07-04/review.py docs/reports/sp07-04/acceptance.json docs/reports/sp07-04/repeat.json
python -B core/infra/local/chrome-devices/control.py compile .trial/sp07-04-tools
python -Bu clients/chrome-plugin/tests/devices.py .trial/sp07-04-new-evidence.json
```

試跑曾發現 Chrome 儲存物件會改變欄位順序。首機續辦改為保存原封套的序列化文字，重新核對摘要並取得新的短效挑戰；部署配對資料則逐欄比對。正式驗收涵蓋這兩個情境。需求對應 F05–F10、F22、S01–S04；證據對應 E03–E06、E08。[修正後的設備頁](../../../clients/chrome-plugin/devices/device.js) · [配對核對邏輯](../../../clients/shared/pair-request/pair.js)

**待驗與審閱。** 目前已記錄 Chrome 專用設定檔、啟用憑證資訊及信任本機 CA 的要求。macOS 實機的憑證能力、安裝、設定檔持久性與重開，以及 Owner 的人工見證，均列待驗。本卡完成的是本機自動化設備驗收，管理頁登入及一般 item 編輯另有各自的 story。[Mac 里程碑](../../memos/local-stack-macos-milestone.md) · [Sprint 07 看板](../../sprint-07-stories.md)
