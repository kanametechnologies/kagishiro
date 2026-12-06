# 本機新設備待批准請求

在 Sprint 04 的 Rancher 試用配置上，加機流程使用原 Vault、原首機與既有的 HTTPS Gateway。甲在可信 Chrome 擴充頁本地解鎖原庫，使用有首機設備證明的 Owner 會話登記 OPAQUE 驗證紀錄。乙在獨立設定檔自行產生不可匯出的 P-256 簽署與收件私鑰。主密碼僅送入該擴充頁的本機 WebAssembly；瀏覽器把 OPAQUE 訊息、簽名與公開金鑰送到自己的服務。

## 從空白專案重跑

Windows 需有 Rancher Desktop 的 Moby 引擎、本機 Chrome、Python／Node、已快取的 Go 1.26 工具鏈及 SP02 鎖定的模組。本機須已有 `kagishiro-sp04-local:ef40a320eef61e95`。驗收器以 `GOPROXY=off` 建置 Linux 驗證端及瀏覽器 WASM；Go 1.26 內附的相符 `wasm_exec.js` 載入在可信擴充頁。每次指定新的證據檔，從 repo 根目錄執行。

```powershell
python -B tools/pair-request/verify.py docs/reports/sp05-01/my-review.json
```

驅動為本輪配置獨立的埠、Chrome 設定檔、預登記聯絡點與 Compose 專案。先在甲的原編輯器寫入並讀回登入項目，於同一設定檔的配對頁建立驗證紀錄，再從乙的配對頁執行正反操作。乙取得待批准結果後，甲以原設備會話在管理清單核對乙的請求及兩把公鑰。收件器故障、回覆遺失、受控到期後，甲仍能以同一 Vault、原 Master Password 及原設備讀回原值。本輪結束後清理一次性專案及卷。[實際瀏覽器操作驅動](../../../tools/pair-request/browser.mjs) · [逐條驗收報告](../../../docs/reports/sp05-01/README.md)

## 元件與資料

- 一般部署疊加原 [Compose](../../infra/local/rancher/compose.yaml)、[試用服務](../../infra/local/rancher/trial.yaml) 及 [配對配置](./compose.yaml)。`PAIR_SOURCE` 指本目錄，`PAIR_AUTHORITY` 指本機編譯的 Linux 程式。只有原 Gateway 公開在回環位址。兩個收件器與後端用各自的 Unix socket，無對外網路；測試收件口只在各自容器內。
- 既有首機向服務端建立註冊資料前，可信頁先用該密碼實際解開同一個既有 Vault，再經原 Portal 驗證並取得設備綁定的授權。部署已存在驗證紀錄時拒絕重新註冊。加機用的部署、Vault、Owner、聯絡點版本與用途都與甲預置的資料核對。
- 發碼前沿用 SP02 的 OPAQUE 驗證與雙收件器邏輯。PAKE 臨時設備針對本次交易與兩把常駐公鑰摘要簽名。之後每次核驗以乙的簽署鍵證明持有，並核對 HTTP 方法、位置、一次性證明、請求內容與作用範圍。伺服器在同一 SQLite 交易寫入唯一的待批准結果與事件；回覆遺失可憑原設備與請求 ID 查回。
- 一般配對頁顯示原 Vault 設定、發碼、兩通道驗證、提交、查詢、取消及甲側待批准清單。加機請求沿用該測試配置的 90 秒有效期間；取消或到期會拒絕續辦。收件器失聯使該請求取消，Owner 可開始新的請求。服務重啟後，尚未完成的通道流程須重開；已耐久提交且仍在有效期的待批准結果可查回。
- 驗收用 [疊加配置](./acceptance.yaml) 提供截斷回覆及推進專案時鐘的私有控制。依據真實服務端時鐘和兩個獨立收件器保存去敏時序，發送後的合成驗證碼只暫存在隔離收件程序記憶體，讀取一次即移除，過期不再供讀取。歷史記錄僅保留接收通道、測試收件代號、請求代號、時間與序號。
- SP05-01 的結果是待批准；舊設備核准與定向交付分別由 02、06 接續。這個本機 Chrome 配置使用固定測試聯絡點，OPAQUE 沿用 SP02 候選。跨物理機、Firefox、正式簡訊及 Email 供應商與正式密碼學審查另行驗證。

[Story Card](../../../docs/stories/sprint-05/sp05-01.md) · [SP02 發碼前證明](../../../docs/reports/sp02-03/README.md) · [SP02 雙通道](../../../docs/reports/sp02-04/README.md)

## 舊設備核對與批准

乙在可信配對頁完成兩個通道後選「在新設備顯示核對資訊」。甲在自己的可信頁輸入該請求、原 Master Password 及自己取得的 Portal 連線碼，選「在舊設備解鎖並檢視請求」。核對兩端的部署、Vault、用途、請求及兩個公鑰指紋。甲輸入乙畫面上的六組核對碼後，可選「批准此設備」，或直接選「拒絕此設備」。同名設備仍有不同指紋及核對碼。

甲按下批准時，擴充頁先將本次核對的綁定保存於本機 IndexedDB。伺服器在 SQLite 交易內核對甲的有效會話、持有證明、部署與 SP05-05 設備清冊，針對同一請求只提交一次決定。回覆中斷後，甲重新解鎖、查回同一請求，客戶端逐欄比對先前的本機意圖後才保存批准代號。供定向交付使用的 `verifiedLocalApproval(request, access)` 會驗兩份紀錄仍然相符且批准仍有效。[SP05-02 驗收報告](../../../docs/reports/sp05-02/README.md)

從空白卷及三個新 Chrome 設定檔重跑，使用尚未存在的證據檔名。工具同步保留兩端核對畫面的 PNG。

```powershell
python -B tools/pair-approval/verify.py docs/reports/sp05-02/my-review.json
```
