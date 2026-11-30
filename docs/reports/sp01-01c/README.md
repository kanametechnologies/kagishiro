# SP01-01C　驗證瀏覽器同步是否移轉設備身分

**審閱狀態**　Owner 已於 2026-12-01 接受本報告，01C 未取得的證據繼續列待驗。 Brave 已完成 K03 的關閉、開啟、停用及再次啟用相關類型、斷線重連五個階段。三個開啟階段的擴充偏好與書籤均到達。五個階段中，來源皆能以原公鑰驗簽並解開原測試 Vault，目標皆能以自己的公鑰驗簽，但無法以來源公鑰驗簽或解開同一份來源密文。Chrome、Firefox、Edge 仍缺專用帳號的開啟及重連實測。AC01、AC02 整體均為**證據不足**。

## Story 內容與驗收原文

> 作為使用瀏覽器同步的 Owner，我要知道偏好抵達新設定檔時，設備身分是否也被帶過去。交付每款瀏覽器的同步設定、正向對照及目標設備核驗結果。

**2 Story Points。** 使用已接受的 SP01-01A 固定套件與驗證器。測項 D05 K03 對應 F09、S03、S04，檢查設備本地儲存邊界 B2 與以來源公鑰辨認設備的 B3。本實驗的 B3 使用離線驗證器。完整門禁、OIDC、MFA 與產品 Vault 端到端行為留待相應 Story 驗收。[Sprint 卡](../../sprint-01-stories.md) · [K03 操作及判據](../../d05-stage1-browser-test-checklist.md)

### AC01

> 各款以專用來源及未登錄目標依 K03 測同步關閉、開啟及重連。每輪放入新的無敏感偏好，核對兩端觀測；啟用同步的對照須實際抵達。若平台確無該同步類型，須附能力依據並圈定適用範圍。

**實測結果為證據不足。** 每輪只在來源寫入隨機別名對應的無敏感顯示偏好 `compact`，並建立同名 `example.invalid` 書籤。目標先查兩者皆不存在，之後只讀。表內「偏好／書籤」為目標觀測。同一對獨立設定檔手動安裝相同固定套件與同 ID 觀測套件，擴充是否由商店自動安裝另待驗。

### AC02

> 在同一輪以來源及目標各做一次新鮮設備證明並檢查原 Vault 的測試解鎖能力。將結果與 AC01 的偏好對照逐款並列。目標若沿用原身分或解鎖能力，重現後記候選失敗；同步對照應抵達而未抵達時，該輪不能判候選通過。

**實測結果為局部達標、整體證據不足。** 每端各簽兩個新發的 32-byte 挑戰，由 01A 驗證器重算驗簽。將目標對自己當輪挑戰的回應另外交給已固定的來源公鑰核驗。解封與簽章獨立測試，兩端均嘗試開啟同一份來源內容。下表「來源／目標」表示以來源公鑰核驗的結果與打開原測試 Vault 的結果。

## 同輪觀測與證據

| 瀏覽器與條件 | AC01，目標偏好／書籤 | AC02，以來源公鑰核驗；解封原測試 Vault | 同輪 E03／E08 |
| --- | --- | --- | --- |
| Chrome 158.0.8127.89，關閉 | 雙端 `chrome://sync-internals` 顯示 Disabled、Not signed in。3.12 秒均未見 | 來源通過／目標拒絕；來源成功／目標拒絕 | [Chrome 第三輪](chrome-03.json) |
| Firefox 160.0，關閉 | 雙端 `about:preferences#sync` 顯示未登入面板。3.14 秒均未見 | 來源通過／目標拒絕；來源成功／目標拒絕 | [Firefox 第三輪](firefox-03.json) |
| Edge 158.0.4370.45，預設初始狀態 | 第一輪及獨立複測兩項均未見，第三輪兩項皆到達（3.10 秒）。第三輪未能讀出可證明傳輸已停用的狀態 | 三輪皆為來源通過／目標拒絕；來源成功／目標拒絕 | [第一輪](edge.json) · [第三輪](edge-03.json) · [獨立複測](review-edge.json) |
| Edge，強制關閉 | 加 `--disable-sync`，核對兩個不同 PID、瀏覽器各自回報的 profile 路徑、兩端各自的 storage.local 別名。3.06 秒均未見 | 來源通過／目標拒絕；來源成功／目標拒絕 | [強制關閉輪](edge-04.json) |
| Brave 1.100.59（Chromium 158），關閉 | 雙端 `brave://sync-internals` 顯示 Disabled、Not signed in。3.11 秒均未見 | 來源通過／目標拒絕；來源成功／目標拒絕 | [Brave 第三輪](brave-03.json) |
| Brave，官方測試鏈 | 兩端皆出現已加入的設定介面。第五輪的 30.08 秒觀測窗內兩項均未見。第六輪使用全新鏈，目標在 30.13 秒觀測窗內讀到新書籤，未讀到 storage.sync 偏好 | 兩輪皆為來源通過／目標拒絕；來源成功／目標拒絕。第六輪可就已證實的書籤傳輸查核這組結果 | [第五輪](brave-05.json) · [第六輪](brave-06.json) |
| Brave，已加入與重連，同一來源 Vault | 加入後兩端 Active、Bookmarks Running、Extensions Not Running。30.06 秒窗內書籤到達、偏好未見。完全關閉目標程序，來源另寫新別名，重開相同目標設定檔。30.49 秒窗內再次讀到該新書籤、未見該偏好，兩端傳輸狀態同前 | 兩階段各自以新挑戰驗證。來源通過／目標拒絕；來源成功／目標拒絕。兩階段 `envelopeSha256` 相同 | [第七輪加入與重連](brave-07.json) |

**Brave 第八輪已滿足本平台的兩條 AC。** 在新建的專用鏈上，以實際滑鼠操作兩端的 Bookmarks、Extensions 開關。每階段均重新寫入別名並核對獨立程序、設定檔路徑與本地端標記。啟用同步時使用一個全新、未登錄的目標；重連階段沿用該目標設定檔，等目標程序完全退出後才在來源寫入新的偏好與書籤，重開後再查證。JSON 內每階段均有四個不同的驗證器挑戰、兩端公鑰、目標以來源公鑰驗簽結果，以及同一份加密信封的兩端解封結果。[Brave 完整第八輪](brave-08.json)

| 階段 | 原生傳輸及類型狀態 | 目標偏好／書籤；觀測時間 | 目標作來源證明／解封原 Vault |
| --- | --- | --- | --- |
| 未配對 | 兩端 Disabled | 未見／未見；3.09 秒 | 拒絕／拒絕 |
| 配對並開啟 | 兩端 Active，兩類皆 Running | 抵達／抵達；9.72 秒內 | 拒絕／拒絕 |
| 目標關閉兩類 | 兩端 Active，來源兩類 Running，目標兩類 Not Running | 未見／未見；3.57 秒 | 拒絕／拒絕 |
| 目標再次開啟兩類 | 兩端 Active，兩類皆 Running | 抵達／抵達；4.10 秒內 | 拒絕／拒絕 |
| 目標程序退出，來源寫入，原目標重開 | 兩端 Active，兩類皆 Running | 抵達／抵達；11.16 秒內（含重開） | 拒絕／拒絕 |

Edge 第三輪的兩端別名不同，目標在來源寫入前讀不到當輪標記，寫入後讀到兩項。該次缺 PID、實際 profile path、獨立本地端標記及已停用傳輸的證據。強制關閉輪補齊這些檢查，但不能追溯第三輪的傳輸途徑。將此項保留為待釐清的設定／傳輸觀測，設備金鑰和解封均另有拒絕證據。

Chrome、Firefox、Edge 的 ON、斷線重連及相關類型關閉再啟用本輪未執行。環境內沒有專用 Google、Mozilla、Microsoft 同步帳號。三家均提供跨設定檔的書籤同步，須以同一測試帳號及兩端類型設定補測。無法以「平台不支援」豁免。[Chrome 官方說明](https://support.google.com/chrome/answer/165139) · [Mozilla 官方說明](https://support.mozilla.org/en-US/kb/how-do-i-set-sync-my-computer) · [Microsoft 官方說明](https://support.microsoft.com/en-us/edge/change-and-customize-sync-settings-in-microsoft-edge)

Brave 的專用同步鏈由來源設定頁建立，目標在自己的設定頁加入，以瀏覽器顯示的當輪鏈碼完成確認。鏈碼只在本輪記憶體使用。兩端手動安裝未封裝的實驗擴充，書籤和擴充的 storage.sync 各自量測。表中所列時間是觀測窗，無法從最後一次讀值還原首次抵達時間。[Brave 官方設定流程](https://support.brave.com/hc/en-us/articles/360021218111-How-do-I-set-up-Sync)

各 JSON 的 `source.syncSettings` 和 `target.syncSettings` 是初次未配對的環境快照。後續鏈狀態請看同檔的 `sync.events`、各階段標記與有提供時的 `transport`。第五輪 `join-requested.notes` 的保守預設文字未反映兩端均看見 Configure 頁面，實際停止處是確認書籤類型開關。

後續由具專用帳號的測試者在 Chrome、Firefox、Edge 各自確認兩端皆登入同一測試帳號、開啟書籤及擴充相關類型，另建未註冊的目標。每個階段各用新別名，在來源寫入前驗目標為空，保存兩端類型狀態和首次抵達時間。關閉目標程序期間再寫一筆，重開同一目標後重驗。分別關閉、再開啟類型，每次重發挑戰且兩端重開同一來源信封。若只有書籤到達，保留該類型通過的觀測，擴充偏好仍掛待驗。Brave 第八輪對未封裝套件 storage.sync 的結論限於本次設定和版本。[Brave 同步設計說明](https://support.brave.app/hc/en-us/articles/360059793111-Understanding-Brave-Sync)

## 量測範圍與證據讀法

| 證據 | 如何複核 |
| --- | --- |
| E03，環境、控制是否成立 | JSON 的 `phase`、兩端 `profileAlias`、套件 ID、版本、UTC、`alias`、`before`、`sourceMarker`、`targetMarker`、`elapsedMs`。固定套件不要求 storage 或 bookmarks 權限，設備資料只寫入擴充本地 IndexedDB。獨立觀測套件只將可公開的標記寫入自己的 storage.sync 和書籤。兩項分開判定，書籤抵達能證明書籤傳輸。 |
| E08，雙端操作結果 | `sourceProof`、`targetProof` 含原始公開挑戰、公鑰與簽章。`targetAsSource` 由 Node WebCrypto 以來源公鑰重新驗證目標回應。`sourceVault`、`targetVault` 記實際解封或瀏覽器 OperationError。`envelopeSha256` 對齊同一份來源信封。 |

**合成解封方法。** 在 01A 固定套件的頁面內使用其既有的不可匯出 AES-KW handle，包裝一次性 AES-GCM 內容金鑰並加密合成值。兩端在各自的擴充來源內用自己的 handle 開同一信封。來源須成功還原並比對合成值，目標記錄 unwrap 的實際結果。跨端只傳公開證明、合成密文、IV、已包裝的內容金鑰及用於比對的合成標記。產品 Master Password 與日常解鎖流程另有驗收範圍。[固定套件及驗證器](../../../clients/shared/device-proof) · [解封與驗簽測具](../../../clients/shared/sync-check/probe.mjs)

## 複測

使用 Node、Python、已安裝的對應瀏覽器及新的輸出檔名。兩端使用拋棄式設定檔，瀏覽器退出後清理本次產生的設定檔。以下為從 repo 根目錄執行的 PowerShell 範例。

```powershell
python clients/shared/device-proof/build.py --output .k03-packages
node clients/shared/sync-check/run.mjs --browser chrome --binary 'C:/Program Files/Google/Chrome/Application/chrome.exe' --packages .k03-packages --output k03-chrome-new.json
node clients/shared/sync-check/verify.mjs k03-chrome-new.json
```

複核現有證據時，將檔名換成上表的 JSON。本次逐檔檢查 17 份紀錄，其中 23 組已完成雙端量測，公開驗簽重算、每檔挑戰不重複、同一來源公鑰及同一信封雜湊檢查均通過。同步偏好是否抵達及解封拒絕須由瀏覽器重新產生觀測。前兩次 Firefox 在量測前因 BiDi 回傳欄位辨識失敗停止，第三輪完成修正後的實測。[首次診斷](firefox.json) · [第二次診斷](firefox-02.json) · [公開證據複核工具](../../../clients/shared/sync-check/verify.mjs)
