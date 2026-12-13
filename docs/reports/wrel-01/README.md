# WREL-01　用 Windows 安裝器建立本機 stack

**5 SP · 2026-12-11 · Owner 已接受第一批報告，原待驗項保留。** Windows 上的安裝、服務檢查與保留卷啟停已實測。AC03 通過。AC01 與 AC02 有部分實機證據，仍各有未實測條件。這份報告對應 [Windows 里程碑 Release 計畫](../../windows-local-preview-release-plan.md)。

**Story 內容。** Owner 雙擊安裝器，即可在自己的 Rancher Desktop 建立後端，取得可重開的本機管理入口。此次交付 x64 WinForms EXE、包內的離線後端映像、配對程式、宿主執行環境、備份元件與修復提示。安裝後，Owner 可從 Windows 入口開啟同一份安裝、檢查狀態或啟停專案。首機註冊及以 Master Password 登入管理後臺另由 WREL-04 驗收。

**受測版本。** Windows 11 build 26100、Rancher Desktop WSL 的 Linux/amd64 Moby 29.1.3。最終 EXE 為 `Kagishiro-0.1.0-preview.1-windows-x64-setup.exe`，32,709,632 bytes，SHA-256 為 `877698e34b21fef5f5b0800e06f1bc38ebf6d3859824a46307bc6f7bf2abf584`。內嵌 687 個檔案，包括 CPython 3.12.10、固定 OCI 映像及其授權資料。Windows Authenticode 顯示 `NotSigned`，獨立發布清單驗證由 WREL-03 交證。[環境](./evidence/final/environment.json) · [封裝大小與摘要](./evidence/final/package.json)

## AC01　以包內元件從空白部署啟動

> 在符合前提、無 Kagishiro 映像與資料的 Windows 上斷開外網，雙擊安裝器。只用包內映像及工具啟動來源服務、本機驗證通道及異構備份；畫面列出管理網址、服務健康、專案及備份位置。留存套件／映像摘要、空白起點、健康檢查、監聽與卷清冊，外部映像拉取為零。

**判定：證據不足。** 最終版由測試程序開啟真正的 WinForms 視窗並操作「安裝 / 重試」按鈕。以全新安裝目錄與獨立專案 `kg-win-b73ad9e6bb60`，實際由 EXE 攜入的映像檔執行本地載入，經包內 Python 與主機 Rancher 建立後端。Gateway、backend、receiver、sms、email 的健康探測全部通過。備份的 destination 為 healthy，worker、snapshot、reader 在獨立專案運行；掛載清冊顯示來源卷與異構目的地卷分開。畫面列出兩個卷、Vault、專案與管理網址，來源 Gateway 在 `127.0.0.1:48428` 監聽，其他八個角色沒有發布宿主埠。[畫面文字與九個容器實際掛載](./evidence/final/install.json) · [映像事件](./evidence/final/image-events.json)

按「管理後臺」顯示本次 HTTPS 管理網址與尚待首機綁定的狀態，沒有開啟日常 Chrome 設定檔。以安裝時取得的 CA 驗 TLS 後讀管理入口，在首機啟用前收到 HTTP 403。[管理入口狀態](./evidence/final/install.json) · [TLS 及 HTTP 觀測](./evidence/final/lifecycle.json)

本批審閱保留最終測試專案 `kg-win-b73ad9e6bb60`。此工作站的已安裝入口在 `.trial/wrel01-reviewed-gui/Kagishiro Windows Preview.lnk`，管理網址為 `https://127.0.0.1:48428/manage/`。這個專案專用於合成資料與第一批驗收，尚未註冊 Owner。

本輪起始沒有該專案與安裝資料，宿主的共享 Rancher 引擎已有相同映像。觀測期間映像 pull 次數為零，未拔除整台 PC 的外網，也未由獨立人員在檔案總管實際雙擊。補驗時使用已完成 Rancher 初始化、從未載入 Kagishiro 映像的乾淨 Windows PC／VM，先留存映像、卷、網路及主機斷網清冊，再由驗收者雙擊同一摘要的 EXE，核對上述九個角色及實際 Gateway。

## AC02　五種前置條件不符時停止並提供重試

> 分別在 Rancher 未啟動、引擎不符、連線指向遠端、預定埠衝突及空間不足時執行。畫面顯示具體原因、修復方式與重試，既有專案、卷及引擎設定不被更動。附每例判定與前後差異。

**判定：證據不足。** 五項均有實作。以同一包確認了兩個實際錯誤條件、兩個由唯讀引擎回應驅動的真實視窗錯誤，及一個容量邊界測試。觀測如下。

| 條件 | 實際操作與結果 | 證據 |
| --- | --- | --- |
| 連線指向遠端 | 只對本次安裝程序設定遠端 `DOCKER_HOST`。安裝器在建立專案前停止，畫面要求改回本機 Rancher。沒有對該位址發請求。 | [視窗回執](./evidence/final/negative-live.json) |
| 預定埠衝突 | 由另一個本機 socket 實際佔用選定埠，以 GUI 重試。畫面要求釋放或更換埠。釋放後由同一安裝入口成功部署。兩個失敗分支結束時都沒有建立專案預約。 | [錯誤畫面](./evidence/final/negative-live.json) · [成功重試](./evidence/final/install.json) |
| Rancher 未啟動 | 使用隔離的唯讀 CLI 回應重現本機 Docker API 未就緒，最終 EXE 提示啟動 Rancher、確認 Moby 就緒並重試。共享 Rancher 在這個對照中持續運行。 | [回應來源、畫面與前後資源](./evidence/final/preflight-fixtures.json) |
| 引擎不符 | 唯讀 CLI 提供不同引擎的真實格式資訊。安裝器顯示所需的本機 Rancher Linux x64 Moby，引擎及卷的讀取清冊未變。 | [引擎分支與資源對照](./evidence/final/preflight-fixtures.json) |
| 空間不足 | 對後端正式容量檢查提供 268,435,455 可用 bytes，比 256 MiB 門檻少 1 byte，測得拒絕與釋放空間提示。此例未用容量已不足的實際卷操作整個 Windows 視窗。 | [容量值與錯誤](./evidence/final/preflight-fixtures.json) |

要補齊此條 AC，需在專用 Windows 實際停止 Rancher、切到另一引擎及使用容量受限的實際卷，各由 EXE 圖形入口觸發拒絕、修復後重查，再讀回原專案與引擎設定。

## AC03　由已安裝的 Windows 入口保留卷啟停

> 從安裝後的 Windows 入口停止再啟動自己的 stack。原專案、卷及 HTTPS 管理網址持續相符。只發布本機回環 Gateway，其他 Rancher 專案繼續運行。附兩個專案的健康狀態與實際監聽。

**判定：通過。** 測試使用已裝到專用 Windows 使用者目錄的 EXE 操作「停止」與「啟動」，並從 Windows 捷徑讀回目標及參數。停止後來源與備份兩組運行中的容器均為零，回環 TCP 連接埠已關閉。重啟後五個來源服務、四個備份角色重新就緒，專案、兩個卷、部署、Vault、HTTPS 管理網址均與停止前一致。實際 TLS 握手成功。另一套獨立測試 Rancher 專案的 Gateway 在三個觀測點保持相同容器 ID、啟動時間及 healthy。[捷徑及安裝檔摘要](./evidence/final/shortcut.json) · [停止、重新啟動、TLS 與另一專案觀測](./evidence/final/lifecycle.json)

## 重跑與修正紀錄

安裝器來源與離線建置入口是 [Setup.cs](../../../core/infra/local/windows-preview/Setup.cs)、[build.py](../../../core/infra/local/windows-preview/build.py) 與 [owner.py](../../../core/infra/local/windows-preview/owner.py)。在本機具備基線輸入時，從專案根目錄重建工程候選包：

```powershell
python -B core/infra/local/windows-preview/build.py --image .trial/sp04-int1/kit/image.tar --binaries .trial/sp07-04-tools --output .trial/wrel-preview-rebuild
```

用 [Win32 視窗重跑工具](../../../core/infra/local/windows-preview/check_gui.py) 指定受測 EXE、全新專案目錄、單獨證據目錄、可用測試埠，以及另一個已健康且由驗收者管理的 Rancher 專案。工具只讀取其對照 Gateway。引擎拒絕及空間邊界可依 [故障對照工具](../../../core/infra/local/windows-preview/check_preflight.py) 重驗。兩者皆為工程驗收工具，Owner 日常啟停使用 Windows 捷徑。

早期試跑發現無主控台啟動時不應設定 console 輸出編碼，另發現 Windows 暫時持有新解壓檔時可能拒絕立刻更名。已移除該主控台依賴，並加上有限次數重試。前一版亦重跑本機部署與保留卷啟停；上列正式判定取自 `evidence/final/` 的最終 EXE。[前一版環境與摘要](./evidence/environment.json) · [前一版啟停結果](./evidence/lifecycle.json)
