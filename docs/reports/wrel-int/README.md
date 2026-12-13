# WREL-INT　以同一對候選包獨立驗收並交給 Owner

**2026-12-13 · 5 SP · Owner 已接受本機工程驗收報告。** 從空白部署到重建、隔離主庫及逐版還原，使用同一對 `0.1.0-preview.3` 安裝器與插件。AC02 和 AC03 的工程驗收通過。AC01 有本機實測證據，仍缺乾淨 Windows、整機斷外網與獨立人工操作。人工見證仍待補，尚未達到[里程碑計畫](../../windows-local-preview-release-plan.md)的 RC 放行條件。未發布。Sprint 08 暫緩。

**Story 內容原文**

> 獨立驗收者在乾淨 Windows 11 x64 上只拿到候選檔案及指引，就能重做 Owner 的整段流程。Owner 收到同一對已驗版本，親手操作後決定是否接受這次 release。

這張卡要讓 Owner 從 Windows 安裝器進入自己的本機 Vault，確認原授權設備可以在容器重建後繼續使用，也能在來源停止後從備份拿回同一筆 item 的每一版。前一版的災備準備仍需工程工具。這次把「準備災備讀取」及「隔離主庫並匯出備份」接到安裝器，插件從安裝目錄取得本次讀者的公開信任資料。兩檔一起換版、簽署並從頭驗收。

| AC | 技術判定 | 本輪最重要的結果 |
| --- | --- | --- |
| AC01 | 部分通過，待補實機與人工見證 | 新專案未重用任何卷。空白起點註冊 1 台設備、建立 1 個 Vault，管理頁以同一身份登入。 |
| AC02 | 本機通過 | 同一 ID 提交兩版。關閉詳情後重新讀取，重建 9 個容器並保留 14 個卷，再次登入讀取。兩次都逐欄符合 v2。 |
| AC03 | 本機技術驗收通過 | 來源停止後以原設備從獨立備份取回 v1、v2，4 個觀測點主庫掛載皆為 0。交付檔重算摘要一致。 |

**Owner 人工結果另計。** 試用見證為「待見證」，尚未選擇接受或 rework。[離線圖文指引與見證表](./owner-guide.html)包含一組可手動重做的合成資料。工程輪使用另外隨機產生的合成值，僅保留摘要。

## 實測檔案與身分

| 項目 | 實測值 |
| --- | --- |
| Windows 安裝器 | `Kagishiro-0.1.0-preview.3-windows-x64-setup.exe`，32,758,272 bytes<br>SHA-256 `dc4a44a1fa4855eb9eac657223fe06c67e7e6e83994ae94d300c892e550b066b` |
| Chrome 離線包 | `Kagishiro-0.1.0-preview.3-chrome-offline.zip`，1,751,128 bytes<br>SHA-256 `58d4007fb614cecbc30c2b75b1745a1995219b22ad0d8618ebc6d87d6f9ab8c9` |
| 專案及入口 | `kg-win-e6d2c833bb34` · `https://127.0.0.1:61487/manage/`，僅本輪使用，測後已停 |
| 部署與 Vault | `local-17044c398bf3d2f6df38ea68` · `vault-c0ca2db96ab88539ffe4e7bf` |
| 首機指紋 | `L-pZKHhzmdy3in_C0s6HLyiv74pCOYI6tanqf1LeDo0` |
| item ID | `872be86d-33d4-4921-84a3-f313599c7c96` |

工程驗收由 Codex 在本機執行。新加坡時間 16:39 至 16:46，JSON 的 `+00:00` 時戳為 UTC。基底 commit 是 `f5c0ddfb969b7ad4d1f64526f758b1298dcf57be`。Windows 工作區變更尚未提交，實際建置輸入另由[來源清冊](./release/source-lock.json)鎖定，505 個列入清冊的檔案逐一複核相符。事後的測試與審閱工具不在發布包中。

工程發布者以 RSA 簽署[原始清單](./release/release-manifest.json)，附[簽章](./release/release-manifest.sig)與[公開憑證](./release/publisher.cer)。信任起點用獨立取得的驗證器和已知憑證指紋。Windows [檔案屬性](./release/windows.json)顯示 EXE 為 `NotSigned`，本機建置檔無下載來源標記。正式下載時 Windows 的提示仍待實機觀測。

## AC01　從空白部署到首機管理登入

**AC 原文**

> 在新 PC 或具備實際 WSL 2／Rancher 的乾淨 Windows VM，記下宿主版本、無 Kagishiro 快取／卷／設定檔的起點與兩包摘要。阻斷外網、保留本機連線，依 01–04 從雙擊安裝、載入插件到首機及管理登入，過程只用圖形介面。證據包含安裝期間的外部依賴觀測、管理畫面及同庫識別。

**實測結果與證據**

| 步驟 | 觀測與判定 | 證據 |
| --- | --- | --- |
| 1. 驗簽與環境 | Windows 11 x64 build 26100，Rancher Desktop WSL 的 Moby 29.1.3，Compose 5.0.1，Chrome 159.0.8154.58。獨立 WinForms 檢查兩個檔案通過。另在零網路能力的 AppContainer 內驗簽，退出碼 0。 | [環境](./evidence/environment.json) · [圖形核對](./evidence/01-verify.png) · [隔離驗簽](./release/offline.json) |
| 2. 安裝 | 由實際 EXE 的「安裝 / 重試」按鈕建立新專案。來源 5 個、備份 4 個服務啟動。與安裝前比對，重用既有卷數為 0。只有 Gateway 發布 `127.0.0.1:61487`。其他 8 個角色的網路模式是 `none`。 | [安裝回執與容器、卷清冊](./evidence/installation.json) · [網路模式](./evidence/environment.json) |
| 3. 載入與首機 | 安裝器選擇實測 ZIP、核對指紋。專用 Chrome 使用原生目錄選擇器載入，重開沿用原插件。37 個固定檔逐位元相符，連同 4 個部署配置共 41 個檔案。首機前 Vault、設備、版本皆空。核對公開 JWK、設備指紋與部署，用本機 Owner／MFA 測試碼取得單次授權。完成首機後只有 1 個 Vault、1 台 active 設備、0 個版本。 | [首機視窗](./evidence/02-authorization.png) · [註冊前後與公開綁定摘要](./evidence/enrollment.json) |
| 4. 管理登入 | 安裝器驗證插件簽署的公開授權檔。從管理頁發起登入，在可信插件輸入原 Master Password 與本機兩碼。管理頁顯示「已登入」，目前設備與註冊指紋一致，部署及 Vault 與安裝結果相同，管理頁密碼欄位為 0。 | [管理畫面](./evidence/03-management.png) · [畫面欄位及本機來源](./evidence/03-management.json) |

**仍缺的證據。** 主機已有 Kagishiro 映像及 340 個 `kg-` 前綴卷，僅本次安裝目錄、專用 Chrome 設定檔、部署和卷全新。宿主外網沒有完整阻斷。封裝檢查可見映像和執行材料，容器及頁面觀測只涵蓋受測路徑，無整段宿主連外封鎖或完整流量紀錄。驗簽程序的網路隔離不延伸到整台主機。

本輪用自動化操作實際 WinForms、Chrome 與原生選檔視窗。以 `--home` 指定隔離路徑，預先配置該設定檔的 CA 和憑證觀測功能，透過 Chrome 測試介面叫出目錄選擇器。多數登入與讀寫使用無頭 Chrome。須由獨立驗收者在乾淨 Windows 上阻斷外網，依指引從雙擊、手動信任 CA、啟用插件到登入全程使用圖形介面，並保存下載提示、起點與外部依賴觀測。AC01 保留待驗。

## AC02　同一筆 item 修改、重新拉取與保留卷重建

**AC 原文**

> Owner 的試用腳本須可由獨立驗收者先完整重做。從插件新增合成登入 item v1，修改同一 ID 為 v2，關閉詳情再重新開啟。以新的 Gateway 讀取回執、單筆清單及可信端逐欄比對證明讀回新版。接著依 05 保留卷重建，原 Master Password 及設備仍可登入並重讀同一 v2。附兩次提交、新讀取、重建前後識別與事先記下的答案。

**實測結果與證據**

1. 安裝前先產生兩組不同的標題、帳戶、密碼、網址、多行備註和自訂欄位。16:39:10 留下[完整記錄與逐欄預期摘要](./evidence/oracle.json)，安裝觀測始於 16:39:11。測試端持有合成答案，明文不寫入報告。
2. 從插件新增登入項目，再改同一筆。兩次提交的操作識別各異，主庫查到同一 ID 的兩個版本。關閉詳情後確認欄位已隱藏，重新拉取清單只有一筆。重開後有 **2 次新的** `GET /items/{id}/record`，揭示密碼並逐欄比較，回執、密文摘要與內容符合 v2。[提交、清單、讀取與資料庫對照](./evidence/writes.json)
3. 經安裝器「保留資料重建」替換 9 個容器，兩個專案的 14 個卷名稱、角色與建立時間均保留。用原設備和原 Master Password 再登入，管理頁仍為同一部署、Vault、active 設備。[重建前登入](./evidence/03-management.json) · [重建後登入](./evidence/04-management-rebuilt.json) · [重建後畫面](./evidence/04-management-rebuilt.png)
4. 再以一般有視窗的 Chrome 開啟原設定檔，核對 CA、來源和設備，解鎖後重新拉取。觀察 **3 次新的**記錄 GET，最終 v2 的 5 個標準欄位與自訂欄位全符，操作識別和密文摘要也未改變。[重建前後容器與卷、瀏覽器讀取回執](./evidence/rebuild.json)

| 版本 | 提交操作識別 | 預期、提交及還原的完整內容 SHA-256 |
| --- | --- | --- |
| v1 | `92e98997-1cb4-4578-8dd7-247332c2eb42` | `82597cbda7794fa3fc093ef20a02bcbab5b85c04e5c058dc5bc34fba59d9fa35` |
| v2 | `96e5c499-0f88-4ac7-aa42-1f27e6157460` | `5ef2f1a1953c882ed420983f860a76a2f5d09046b32cd6c520cf034582084b9a` |

**判定為本機通過。** 完整操作順序見[圖文指引](./owner-guide.html)。此處的重新拉取回執來自插件及瀏覽器的請求觀測，未保存授權標頭或明文封包。獨立人員的手動重做仍列在見證表。

## AC03　隔離來源、逐版還原及交接

**AC 原文**

> 在獨立測試部署先讓 v1、v2 備份就緒，隔離來源後用原授權設備從異構備份讀回兩版，核對主庫掛載數為零與版本內容。保存 01–05、INT 的逐 AC 報告及離線重驗指引。交給 Owner 的 EXE 與 ZIP 各自重算摘要後須與實測 RC 相同。Owner 人工結果另記「待見證／接受／rework」，技術測試與人工簽收分列。

**實測結果與證據**

| 步驟 | 觀測與判定 | 證據 |
| --- | --- | --- |
| 1. 固定還原範圍 | 「準備災備讀取」核對原部署預期的兩個版本，獨立備份讀到 2 個 item 物件和 2 個 keywrap。插件在來源仍在線時核對簽署者、讀者、設備和 `cut=2`，保存檢查點。 | [簽署檢查點與插件回執](./evidence/checkpoint.json) · [公開驗簽資料](./evidence/reader-public.json) |
| 2. 隔離主庫 | 經安裝器確認停下 5 個來源服務及備份的 worker、snapshot。從獨立 archive 卷匯出可攜備份。讀者授權服務只掛載獨立的設備目錄卷。匯出後、v1 讀完、v2 讀完、結束時四次觀測的執行中來源與主庫掛載均為 0。 | [隔離採樣、角色掛載及來源卷對照](./evidence/restore.json) |
| 3. 還原兩版 | 重開同一 Chrome 設定檔，以原授權設備、不可匯出私鑰與原密碼選取備份目錄。兩版各完成一次 `/challenge → /approve → /finish`，回執皆為 `read-complete`。兩份各 353 bytes 的 JSON 與事先保留的答案逐欄相等，摘要、版本清單及操作識別吻合。比較後移除兩份合成明文。 | [兩版下載及比較](./evidence/restore.json) · [預期答案摘要](./evidence/oracle.json) · [提交回執](./evidence/writes.json) |
| 4. 恢復運行 | 按「啟動」後來源 5 個、備份 4 個服務恢復，原 Vault、設備和版本不變。測後停止本次專案，保留測試卷。 | [恢復回執](./evidence/resumed.json) · [停止回執](./evidence/stopped.json) |
| 5. 交接與重驗 | 在乾淨交付目錄重驗簽章，重算 EXE、ZIP。將兩檔連同驗簽材料、圖文指引、畫面與摘要打包，再開啟外層 ZIP 逐檔比對。兩檔均與 AC01 相同。交付資料夾也通過無網路能力 AppContainer 驗簽。 | [交接與重讀摘要](./evidence/handoff.json) · [交付目錄離線驗簽](./release/owner-offline.json) · [封裝掃描](./release/payload-audit.json) · [逐檔清冊](./release/packaged-files.json.gz) |

**判定為本機技術驗收通過。** 演練驗證的是從獨立備份取回指定版本內容，沒有把備份覆寫回主庫。兩個卷仍共用同一 Windows／Rancher 主機。本輪依賴災前信任核對、原設備、獨立設備目錄及 30 分鐘有效的本機讀者。整機損失、全部設備遺失、還原到新空白主庫均不在本輪結論內。讀者過期時，需先啟動原部署並重新核對。

## 離線複核與審閱決定

**Owner 圖形流程**　解開 `Kagishiro-0.1.0-preview.3-Owner.zip`，先閱讀 `owner-guide.html`，保留內層 Chrome ZIP 原樣。另從可信途徑取得圖形驗證器及發布者指紋。外層 ZIP 僅供本機交接，工程簽章涵蓋清單中的兩個安裝檔。指引、示範畫面及外層 ZIP 的摘要見[交接回執](./evidence/handoff.json)。私鑰、測試帳密、部署卷與工程測試驅動器均未放入交付包。

**工程複核**　使用已備有 Python 與 cryptography 的工程環境，從儲存庫根目錄執行下列第一行。可驗證發布清單、備份檢查點簽章、先存答案、新讀取、隔離、交接檔案。若僅有報告可移除 `--bundle` 及其路徑，該模式只查回執，不重讀安裝檔。第二行會另建一個全新部署，僅供本機 Windows 工程驗收者用[既有測試環境](../wrel-05/README.md)及[獨立驗證器測試驅動](../../../tools/windows-preview-release/Acceptance.cs)重跑，需未使用過的 `--work` 目錄。

```powershell
python -B tools/windows-preview-release/review_integration.py docs/reports/wrel-int --pin .trial/wrel-int/trust/trusted-pin.txt --bundle .trial/wrel-int/Kagishiro-0.1.0-preview.3-Owner.zip
python -B -X utf8 tools/windows-preview-release/integration.py --stage .trial/wrel-int/owner-0.1.0-preview.3 --verifier .trial/wrel-int/trust/Acceptance.exe --pin .trial/wrel-int/trust/trusted-pin.txt --work .trial/wrel-int-review
```

[複核工具](../../../tools/windows-preview-release/review_integration.py)已對實際交接包通過。另在記憶體逐一變更清單簽章、檢查點簽章、主庫掛載、v1 內容對照、新 GET 及插件交接摘要，6 個異常均被拒絕。[複核結果](./evidence/review.json) · [整合測試流程](../../../tools/windows-preview-release/integration.py)。回執可檢查紀錄間的一致性，無法取代現場見證。

| 已接受的前置報告 | 延續的待驗或限制 |
| --- | --- |
| [WREL-01](../wrel-01/README.md) · [WREL-02](../wrel-02/README.md) · [WREL-03](../wrel-03/README.md) | `preview.1` 的 WREL-01 AC01／02、WREL-02 AC01、WREL-03 AC01 保留部分待驗。包含零快取、整機斷網、實際引擎與空間拒絕、手動信任與載入、Windows 下載提示。 |
| [WREL-04](../wrel-04/README.md) · [WREL-05](../wrel-05/README.md) | `preview.2` 的原測試結果與一次有視窗首機逾時紀錄保留。本次重新跑整合主流程，未將舊版所有時限、故障與重裝測例計為新版重驗。 |

| 決定 | 目前狀態 |
| --- | --- |
| WREL-INT 技術報告 | Owner 已於 2026-12-13 接受，AC01 缺少的實機與人工證據繼續列待驗。 |
| 獨立乾淨機實測與 Owner 親手試用 | 待見證。日期、環境、操作結果與需要修正的步驟留在[見證表](./owner-guide.html)。 |
| Owner 對這對檔案的決定 | ☒ 待見證　☐ 接受　☐ rework |
| RC 及公開發布 | 未放行。Sprint 08 繼續暫緩。 |
