# WREL-04　首機授權及 Master Password 管理登入

**2026-12-11，3 條 AC 本機通過，Owner 已於 2026-12-13 接受報告，原待驗項保留。** 正式安裝器與插件完成中斷續辦，只產生一台設備和一個 Vault。管理後端在真實時間第 60 秒拒絕過期挑戰，在第 900 秒拒絕原管理會話。安裝記錄、觀察到的管理流程 HTTP 請求及容器輸出中，兩個合成密碼的明文命中數均為 0。[逐項實測回執](./evidence/acceptance.json)

**Story 內容。** 單一 Owner 能在圖形引導中核對首機並設定 Master Password，之後隨時從本機管理後臺發起登入。這張卡是 Windows 里程碑的 3 SP 交付。[原始 Story Card](../../windows-local-preview-release-plan.md#wrel-04首機授權及-master-password-管理登入)

受測成品為 `0.1.0-preview.2` 工程候選 r2。安裝器從同一份簽署清單核對 Chrome 離線 ZIP，實際啟動兩包中的程式。Windows x64 安裝器 SHA-256 為 `18058843ce57a4a2ef7a2f674b728953b580ff61be2afaf3f52eb027d2a4c60b`，Chrome ZIP 為 `61aac94e39e23f85e3572bd8e004211b7910722d5139582ec6c7d120dd2986f4`。[發布清單、驗簽結果與兩檔摘要](./release/r2/package-check.json)

## AC01　首機授權、密碼設定與中斷續辦

> 從空白部署核對本次安裝及設備公鑰，經單次授權、本機測試驗證碼、可信插件設定密碼與簽署公開管理綁定。中途關閉後重試只建立一台有效設備與一個 Vault。附關鍵畫面、設備數及去敏回執。

**本機通過。** 同一專案在首次申請前有 0 台設備、0 個 Vault；阻斷最後提交、關閉 Chrome 後再查，仍是 0／0。重新開啟原專用設定檔續辦後，主庫有 1 台有效設備、1 個 Vault。已消耗的授權再次提交，`/first/start` 回覆 HTTP 403。插件下載的綁定與安裝端保存的綁定一致。[WinForms 空白部署畫面](./evidence/01-installation.png) · [三次主庫計數、提交回執與公開綁定摘要](./evidence/first-device.json)

Windows 引導先列出本機入口、部署、Vault 及設備數。Owner 在專用 Chrome 的設備頁核對這兩個識別，將同頁顯示的公開 JWK 和設備指紋帶回引導，勾選已核對，再輸入本機 Owner 碼和 MFA 碼。安裝器向同一部署的私有控制通道申請 90 秒單次授權。Master Password 在可信插件內設定。插件以設備私鑰簽署管理綁定，Owner 把公開 JSON 交回安裝器後，由本機後端驗證設備、部署、Vault 與簽章再啟用管理頁。

用同一個出貨版驗證器檢查三份公開資料。插件簽署的原檔通過，變更簽章一個字元、變更 Vault 識別的兩份資料皆遭拒絕。這三次唯讀檢查完成後，原綁定檔的內容一致。[公開簽章對照測試](./evidence/public-signature.json)

驅動在最後提交前中斷請求，確實關閉 Chrome。再用原設定檔、原設備金鑰、原密碼與同一份未過期授權續辦。成功後再次使用舊授權會收到拒絕。只記錄公開設備指紋、Vault 計數及提交回執。另一個空白專案也完成授權與登入，獨立查主庫得到一台有效設備、一個 Vault，且安裝端保存的公開檔和插件下載內容相同。[獨立查核](./evidence/enrolled-state.json) · [該次登入後的設備清單](./evidence/independent-directory.png)

## AC02　管理登入、錯誤密碼與服務端的到期界線

> 從管理頁發起登入，在可信插件重新輸入正確 Master Password，完成後能看到受保護的設備清單。再以錯誤密碼、未登入管理 API、已滿 60 秒的挑戰及已滿 15 分鐘的會話測試，均拒絕交付管理資料。附服務端時刻、結果及去敏截圖。

**本機通過。** 同一正式後端於 11:27:48 UTC 發出管理會話，回執指定 11:42:48 UTC 到期。保留 Chrome 原分頁與原會話持續等待，不調整時鐘。11:42:46 UTC（+898 秒）仍讀回 1 筆設備，11:42:48 UTC（+900 秒）同一讀取收到 HTTP 403、0 筆設備，介面清空受保護內容。服務端回執使用 Unix 秒，HTTP Date 使用 UTC。[會話起訖、HTTP 回應與設備列數](./evidence/acceptance.json) · [實際到期畫面](./evidence/04-expired.png)

管理頁從 `/manage/` 啟動登入，頁面本身的密碼輸入框數為 0。正確密碼和本機測試碼在可信插件提交，原管理頁顯示 1 筆有效設備。重開管理頁使用錯誤密碼，畫面要求重新登入，設備列和部署資訊都清空。[成功登入的設備清單](./evidence/02-directory.png) · [錯誤密碼的拒絕畫面](./evidence/03-wrong-password.png)

在尚未登入的管理分頁請求 `GET /management/devices`，服務端回覆 HTTP 403，內容只有 `management-refused`。另一次正常登入中，可信插件產生簽署確認，測試驅動在 Chrome 送往後端前暫停該請求，等到挑戰到期才轉送原請求。服務端簽發時刻為 11:28:16 UTC、截止為 11:29:16 UTC，拒絕回應的 HTTP Date 正好是 11:29:16 UTC，HTTP 403，受保護列數為 0。

另由後端容器中的獨立程序載入出貨版 `ManagementMixin`，對同一個測試請求、同一個測試會話及頁面綁定逐秒改變該程序的時鐘。挑戰在 +59 秒准入、+60 秒拒絕。會話在 +899 秒准入、+900 秒拒絕。兩次驗會話皆提供相同測試憑據，此項能單獨檢查伺服器的到期判斷。正式運作中的後端與 Windows 時鐘照常前進。回執記錄服務檔摘要、公鑰指紋、每個受控時刻和結果。[服務端邊界回執](./evidence/service-cutoffs.json) · [獨立程序測試](../../../core/infra/local/windows-preview/check_enrollment_cutoffs.py)

## AC03　三方識別相符與 Master Password 明文掃描

> 管理頁、插件與主庫讀出的公開部署／Vault 識別相同。以合成標記核對安裝記錄、管理請求與後端記錄，Master Password 明文命中數為零，並保留掃描範圍與能辨認標記的對照樣本。

**本機通過。** 以本輪正確和錯誤的兩個隨機合成密碼作為掃描標記，逐位元組找明文。將各標記分別放入記憶體控制樣本，兩次都命中 1 次。回執保留標記 SHA-256、命中數，以及一份可直接重算的公開測試樣本。實際請求內容、權杖及密碼留在本機測試程序的記憶體。[逐路徑、逐檔、逐容器及正對照紀錄](./evidence/acceptance.json)

| 觀察範圍 | 實測量 | 搜尋位元組 | 明文命中 |
| --- | ---: | ---: | ---: |
| 安裝與插件準備記錄、保留卷清冊、部署及管理公開檔 | 8 個檔案 | 8,752 | 0 |
| Chrome 在管理流程送往本次 Gateway 的請求，含 URL、Chrome 提供的標頭及應用層本文 | 32 個觀察事件、12 條路徑 | 22,791 | 0 |
| 來源五個、異構備份四個容器的 stdout 與 stderr | 9 個容器 | 178 | 0 |

請求位元組數是將上述三個觀察欄位序列化後送入掃描器的大小。Chrome 標示有本文的管理請求，觀察器讀不到本文的有 0 筆。容器輸出的 178 bytes 均來自 backend，另外八個容器輸出為空。這項驗收涵蓋表中列出的執行期觀察面。本批成品的包內檔案及靜態掃描另有獨立清冊。[成品核對](./release/r2/package-check.json)

同次登入的管理頁、可信插件讀出的 `deployment.json`、主庫持久卷的 `identity.json` 與唯讀 SQLite 查詢，皆指向部署 `local-61d2978574f33dfdecfb6c43` 和 Vault `vault-7ea5fc72f02b26741b291726`。這裡的主庫 Vault 識別取自 `vaults` 資料表。[管理頁](./evidence/02-directory.png)

## 測試環境、重跑及人工證據

測試在 Windows 11 build 26100、Rancher Desktop WSL 的 Moby 29.1.3 與 Chrome 158.0.8127.108 的隔離設定檔上執行。安裝與插件準備使用正式 EXE 的操作入口，首機授權、取碼及選擇簽章檔使用實際 WinForms 控件。登入及錯誤提示由實際 Chrome 頁面產生。測試程式自動將本次部署 CA 放入該設定檔的憑證庫，開啟憑證鏈觀測，再用 Chrome 測試介面載入固定目錄的插件。Owner 在乾淨 PC 手動匯入憑證、點選「載入未封裝項目」及獨立見證的原待驗項繼續保留。這些行為及一般 Chrome 的 UI 步驟已記在 WREL-02。[WREL-02 本機環境與待驗範圍](../wrel-02/README.md)

這張卡建立了四組專用部署，涵蓋選檔驅動診斷、獨立核對及完整計時驗收。結束時依各自的 Compose 專案標籤核對，四個來源專案和四個備份專案的執行中容器數全為 0，保留卷仍在。[停止及保留卷回執](./evidence/stopped.json)

重跑需原始工程候選資料夾、事前獨立取得的工程發布者指紋檔、一個新的測試安裝路徑，以及本機工程環境的 Python、Node、Pillow、Chrome 和 Rancher。驅動建立專用專案，在完整驗收後停止新部署並保留卷。下次從空白環境重跑要換新的安裝路徑。[完整本機測試驅動](../../../core/infra/local/windows-preview/check_enrollment.py)

```powershell
python -B -X utf8 core/infra/local/windows-preview/check_enrollment.py --stage .trial/wrel-wave2/r2 --home .trial/wrel04-fresh --output .trial/wrel04-evidence --pin .trial/wrel03-owner/trusted-pin.txt
```
