# SP04-09 驗收報告｜向 Owner 顯示已儲存與可還原版本

**3 SP · 本機 Rancher Desktop · Owner 已接受本報告。** Owner 在網站改完密碼後，需要知道兩件事：現在可以從主庫讀到哪個密碼，以及失去主庫時，指定的備份目的地最後確認有哪一版。這張 Story 將這兩個結果呈現在原 Chrome、Firefox 擴充頁及免插件頁，並讓 Owner 在儲存回覆不明時查證原操作。[Story Card](../../stories/sprint-04/sp04-09.md)

使用首批本機映像 `sha256:ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b`。每個案例組從獨立的設定檔、單一 Owner、來源卷、備份目的卷、工作進度卷及網站計數器開始。擴充頁由本機 Portal 核對設備，經 HTTPS Gateway 及設備持有證明進入主庫。免插件頁以自己的 Vault 和 Master Password 會話操作。目的端的實際讀取角色另行驗簽、讀取物件及對帳。[來源查詢與權限的獨立驗收](./backend-verified.json) · [啟用狀態查詢的配置](../../../core/infra/local/backup-worker/README.md)

| 實際入口 | 正式輪逐步證據 | 重新建立專案複驗 | 主庫 v2、可還原 v1 的實際畫面 |
| --- | --- | --- | --- |
| Chrome 158 擴充頁 | [Chrome JSON](./acceptance/chrome.json) | [Chrome 複驗](./reproduction/chrome.json) | [Chrome 畫面](./acceptance/chrome.png) |
| Firefox 160 擴充頁 | [Firefox JSON](./acceptance/firefox.json) | [Firefox 複驗](./reproduction/firefox.json) | [Firefox 畫面](./acceptance/firefox.png) |
| Chrome 158 免插件頁 | [免插件 JSON](./acceptance/web.json) | [免插件複驗](./reproduction/web.json) | [免插件畫面](./acceptance/web.png) |

### AC01　網站已改密碼、來源可用、目的端中斷

> 讓合成網站先接受新密碼。目的端中斷時，Owner 在主庫保存更新，主庫回執到達後畫面顯示「已儲存，待備份」，可從主庫使用新值，並指出備份最後可還原 v1。新項目首版尚無副本時明示尚無可還原版本。超過五秒仍未確認時，保留待備份狀態並提示風險。

**步驟與預期。** 先將登入項目 v1 送至實際檔案目的端。由另一個只供測試的本機網站接受一次新密碼，停止目的服務，保留主庫與背景工作。在原頁面保存 v2、重新拉取、另建第二個項目，逐一核對原項目的 v1 下界與新項目的無副本提示。計數器只在收到預期新密碼時增加。

**實測通過。** 三個入口都呈現「已儲存，待備份」，主庫的 v2 真實解密值與網站接受的新值 SHA-256 相同；原項目顯示「最後確認可還原 v1」，第二個 item 的首版顯示「尚無可還原版本」。缺少新版完成證據時立即提示主庫遺失的風險，超過五秒仍未確認再加上五秒提示。重新登入會重新查版本與備份狀態，當下即保留遺失風險提示。五秒文字從本頁首次觀測到該主庫版本算起，刷新會重新觀測；實際資料的 D10 耐久時間另行取證。

**證據。** 各 JSON 的 `primaryRead` 有事前預期與實際解密的摘要、item ID 和版本。正式輪取樣看到五秒提示時，距成功回覆分別為 Chrome 擴充頁 6.045 秒、Firefox 擴充頁 5.197 秒、免插件頁 5.949 秒。這些值包含畫面輪詢及取樣時間。完整值在 `riskObservationMsAfterWriteReply`，`views` 留下 14 個畫面狀態。三張畫面皆使用合成資料及頁面原有的密碼遮蔽。[Chrome 正式輪](./acceptance/chrome.json) · [Firefox 正式輪](./acceptance/firefox.json) · [免插件正式輪](./acceptance/web.json)

### AC02　分辨失敗、未知與原操作已提交

> 分測送出前斷線、確知交易失敗、提交後回覆遺失且已提交／未提交。前兩者顯示「未儲存」，結果未知時顯示「儲存結果待確認」。查原操作後才依其狀態呈現已存、允許原樣重試或提示前版衝突。網站成功改密碼的次數維持一次，每次成功操作只產生一個主庫版本。

| 操作及預期 | 三個入口的實測結果 |
| --- | --- |
| 瀏覽器在送出前已知離線，該次不應送出 PUT | 顯示「未儲存 · 送出前已離線」，該階段的 PUT 計數為 0。以驗收專屬瀏覽器探針控制 `navigator.onLine`，檢查頁面確實停在送出之前。 |
| 人為限制本輪 SQLite 可用頁數，使事件寫入時發生容量錯誤 | 真實交易回滾，後端回 503 `storage-unavailable`。畫面顯示「未儲存」，來源實查的原有四筆版本與操作完全相同。 |
| 讓實際主庫提交 v4，再遮斷給應用程式的成功回覆 | 顯示「儲存結果待確認」。刷新、重新登入後，按「確認上次儲存」以原 item、操作 ID 查得 200 及原密文摘要，顯示「已查回原操作」，只有一筆 v4。 |
| 讓實際資料庫回滾，同時遮斷該次拒絕回覆 | 先顯示「儲存結果待確認」。查原操作回 404，核對前版仍為 v4，才顯示「可重送原操作」。明選重送後沿用原操作 ID 和完全相同的密文，產生一筆 v5。 |
| 原操作未提交，但另一筆已授權的操作取得同一前版 | 再查原操作及最新主庫版，確認落後後提示「未儲存 · 前版衝突」。v6 的來源操作 ID 屬於勝方，未替失敗操作新增任何版本。 |

**實測通過。** 每套來源的七筆提交是原項目 v1–v6 和第二個項目 v1，七個操作 ID 互異，與目的端七份簽署清單逐一相符。每次失敗、查證、重送和重登後，網站成功改密碼的總數仍為一次。頁面僅在此分頁保存尚待查證的 Vault／item／操作定位及預期摘要，提交回執確認後移除；原樣重送需要當前已解鎖頁面仍持有該次密文。

**證據。** `attemptCounts`、`siteChanges`、`siteCountAfterRetries`、`retriedOperation`、`competing` 和 `sourceRows` 可對回 `events` 中的 PUT、查原操作 GET、HTTP 狀態與當時是否交給頁面。最終獨立讀者清冊在 `destination.versions`。[Chrome 複驗](./reproduction/chrome.json) · [Firefox 複驗](./reproduction/firefox.json) · [免插件複驗](./reproduction/web.json)

### AC03　目的端完成與回覆到達先後不同

> 讓目的端已齊備但其確認遲到，另讓 v2 回覆晚於 v3。畫面只在查到該版本完成證據後顯示「已備份」及可還原版本；收到舊回覆或刷新／重新登入後都不會把未確認的新版本顯示為已備份。恢復連線後，Owner 無須再次編輯或按儲存。

**步驟與預期。** v2 待備份時刷新並重新登入，確認主庫 v2 與可還原 v1 同時可見。接回目的服務，由工作程序自動補傳。驗收探針暫扣真實 v2 完成觀測，讓後續查詢先看到已取得的上一個真實待辦觀測；接著寫入 v3，讀到 v3 完成後，才將原先扣住的 v2 回覆交給頁面。最後重新登入與查證。

**實測通過。** 確認尚未交給畫面時，獨立讀者已可讀 v2，但三個入口均僅顯示原先確認的 v1。目的服務恢復後，v2 與第二個項目完全由 worker 補傳，沒有為它們再次按保存。v3 是用來測試回覆次序的獨立修改；只有收到 v3 完成證據才顯示「已備份 · 可還原 v3」。v2 舊回覆實際交付後，畫面仍為 v3，另一輪刷新及登入後也重新查得 v3。

**證據。** `readyWhileConfirmationHeld` 是暫扣時獨立 reader 的清冊；`events` 中 `delayed` 的 v2 與該 item 的 v3 共用同一頁面的單調時鐘，`deliveredAt` 可核對舊回覆何時釋放。`views` 中 `fresh login`、`confirmation withheld`、`late v2`、`reverified v3` 分列畫面。後端獨立測試亦涵蓋進度卷缺失、錯來源、錯 Vault、錯操作／密文摘要及尚未結清等情形，回覆會區分「確定尚無副本」與「無法查證」。[後端證據](./backend-verified.json) · [狀態顯示與過期回覆處理](../../../clients/local-web/endpoint.js)

### 獨立重跑與範圍

於工作目錄執行以下三條命令，為每次重跑選新的 JSON 和同名 PNG 路徑。需有本機原映像、Chrome、Firefox、Node 和 Python，並沿用本專案的瀏覽器驅動與 Python 相依套件。驗收器會建立自己的來源／目的端專案、設定檔及暫存卷，完成後清理本輪資源。正式輪與複驗皆為自動驅動本機瀏覽器。

```powershell
python -B tools/backup-status/verify.py chrome  docs/reports/sp04-09/my-run/chrome.json
python -B tools/backup-status/verify.py firefox docs/reports/sp04-09/my-run/firefox.json
python -B tools/backup-status/verify.py web     docs/reports/sp04-09/my-run/web.json
```

實際受測元件包含兩套主庫、已授權服務入口、背景工作、獨立目的端檔案儲存與讀者。瀏覽器探針只控制離線訊號及已收到的真實回覆何時交給頁面，SQLite 容量中斷只掛入一次性測試服務。合成網站用獨立表單接受改密碼，用於計數；自動填表仍由其專屬 Sprint 驗收。可還原版是該配置最近已核對的目的端簽署回執；持續驗證災時材料、授權與當下解密能力，依其獨立讀者流程及整合驗收取證。[驗收驅動器](../../../tools/backup-status/verify.py) · [瀏覽器情境](../../../tools/backup-status/browser.mjs)

三個入口另以原主庫流程回歸新版儲存、拉取、衝突、鎖定與保留資料卷重建。擴充頁保留對舊會話、設備證明及准入的原拒絕檢查，免插件頁保留跨頁鎖定及重建後四欄實讀。這三份回歸紀錄是本輪產生的新增證據。[Chrome 主庫回歸](./chrome-primary-regression.json) · [Firefox 主庫回歸](./firefox-primary-regression.json) · [免插件主庫回歸](./web-regression.json)

本卡對應 F04、F11、F16、F17、F21、F28、S03、S07，B1、B2、B4、B5、B7，E02／E08／E09 及 D10-03a–03f。本機待備份文字和還原版號的驗收，不代替 SP04-INT2 的逐版五秒實測。
