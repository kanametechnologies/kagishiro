# WREL-02　離線載入 Chrome 插件並核對部署

**3 SP · AC02、AC03 通過，AC01 部分待驗，Owner 已接受報告。** 2026-12-11 在 Windows 11 x64、Rancher Desktop Moby 29.1.3 及 Chrome 158.0.8127.108 實測。同一份最終 ZIP 分別在兩個新專案核對成功。AC01 的 Owner 親手授權與整機斷外網見證另列待驗。[已核准的 Story 與 AC](../../windows-local-preview-release-plan.md#wrel-02離線載入-chrome-插件並核對部署)

**Story 內容。** Owner 收到同一個測試 ZIP，可讓專用 Chrome 設定檔連到自己選定的本機 stack。交付固定版本插件程式、WASM、模板及第三方授權，安裝器只從本機可信來源填入部署配置。Owner 依當次引導核對 CA 並載入固定目錄，插件在真實 TLS 連線上再核對這套後端。[實作與安裝器介面](../../../clients/chrome-plugin/windows-preview/README.md)

| 交付或受測環境 | 本輪識別 |
| --- | --- |
| 離線 ZIP | `Kagishiro-0.1.0-preview.1-chrome-offline.zip`，1,751,300 bytes，SHA-256 `538f4fddee206d6b915565d64b3c3462bde0313de4b557cb80786e84614ee84b`，41 個成員。交付目錄為儲存庫的 `.trial/wrel-preview/`。 |
| 版本與協議 | ZIP 發布識別 `0.1.0-preview.1`、既有插件 manifest `0.7.4`、後端 `kagishiro-persistent-v1`。插件權限 `storage`、`webRequest`，線上主機權限限回環 HTTPS，實際連線政策固定到本次部署的埠。 |
| Windows 與網路範圍 | Chrome 顯式使用專用使用者目錄，停用同步和背景網路，非回環代理指向不可用的本機端點，DNS 限於本機。兩套 Rancher 專案只提供本機服務。工程主機保留網路介面。 |
| 結果 | 最終 ZIP 實測 7 次 Gateway 核對，5 次成功，2 次預期拒絕。另有安裝助手拒絕、乾淨專用設定檔的原生選檔與重開驗證。已驗結果及資料來源見下表。 |

## AC01　從專用 Chrome 載入，移走 ZIP 後重開

> 斷網選取 ZIP，由安裝引導產生當次配置並開啟專用 Chrome。Owner 明確同意載入和信任，退出 Chrome、移走原 ZIP 再重開，插件仍從固定目錄載入，ID 保持不變。記錄 Chrome 版本、權限、CA 的實際信任範圍與身分，核對日常設定檔未被安裝插件。

**判定：部分已實測，人工與整機離線證據待驗。** A、B 各取得不同的公開部署、CA 與葉憑證，畫面上的 Vault 與 Gateway 各自相符。測試用 CA 只寫入各專用使用者目錄的 `Default/ServerCertificate`，Windows 信任庫和日常 Chrome 的 CA 均未更動。正式輪把傳入的 ZIP 移走，結束 Chrome 後用固定路徑重新進入 A，ID 和儲存的部署綁定不變。自動化工具在這一輪透過測試通道載入插件。[部署與權限紀錄](./evidence/observations.json) · [實際離線引導](./evidence/guide.png) · [移走 ZIP 後線上核對](./evidence/reopened-after-removing-zip.png)

另作原生載入驗證。自動化在另一個專用設定檔開啟 Chrome 擴充功能頁與 Windows 原生資料夾選擇器，選 A 的固定路徑。等待 Chrome 正常寫入設定檔、結束程序，再從同設定檔重新啟動，沒有再次選檔或呼叫測試載入 API。插件仍為 `ENABLED`，兩次 ID 都是 `bhnndficjkijjkhpnplklgdjpkekpbnc`。唯讀檢查 1 個日常設定檔，前後與本插件相符的安裝紀錄均為 0。若測試通道在 Chrome 寫回前就終止程序，重開只觀察到空清單；正式原生重跑已修正這個測試方法。[原生視窗、重開與日常設定檔回執](./evidence/native-picker.json)

工程測試使用了程式代理選檔及專用測試 CA，人工同意欄仍為「待見證」。補驗時由 Owner 在實際斷開外網的 PC 從安裝器選 ZIP，親自核對公開 CA 並同意在專用 Chrome 載入，移走 ZIP、正常退出及重新開啟，保留畫面及安裝 ID。這個補驗可沿用同一發布組合。

## AC02　同一份 ZIP 分別核對 A／B，錯置或撤回信任遭拒

> 以同一份 ZIP 在 A、B 兩套隔離部署各自完成設定。兩端都能核對自己的 TLS、部署及 Vault。把 A 的公開描述配到 B，或撤回必要憑證信任，再次核對必須拒絕，兩套主庫均無額外授權或資料交付。附公開指紋和拒絕回執。

**判定：通過。** 以下指紋顯示前 16 碼，完整 SHA-256 在 JSON。A 的固定目錄已有綁定時，嘗試用 B 再配置該路徑，助手拒絕覆蓋。移除 B 專用設定檔對本次 CA 的信任，真實 Chrome 回報 `net::ERR_CERT_AUTHORITY_INVALID`。B 仍保存原綁定，重新信任同一公開 CA 後，原插件核對成功。[A 成功畫面](./evidence/bound-a.png) · [B 成功畫面](./evidence/bound-b.png) · [撤回 CA](./evidence/b-withdrawn-trust.png) · [恢復 CA](./evidence/b-trust-restored.png)

| 部署 | Vault | 公開 CA／葉憑證指紋前綴 | 已授權設備（前→後） |
| --- | --- | --- | --- |
| `local-79941f3b353a1ce1640b1ac4` | `vault-8e91184b4e7a60bfc53b68a6` | `600db5d10393c08f`／`761bdae83905337b` | 0 → 0 |
| `local-647f90ed7fd7d1298bfb124a` | `vault-a7484ad5de627185f106ff00` | `f46a440173ae14d1`／`6a3358fb894c7497` | 0 → 0 |

7 次插件 HTTP 請求全是公開綁定 GET，均無認證標頭或 body。兩庫前後的四個狀態計數均為 `[0,0,0,0]`，回執覆蓋的操作沒有建立設備或讀寫 Vault 資料。[逐次請求、設備與來源狀態](./evidence/observations.json)

## AC03　缺件、不相容與缺少憑證資訊後可修復

> 測試 ZIP 缺失、插件與後端協議不相容，以及 Chrome 無所需憑證讀取能力。逐例顯示可行的修復說明，既有綁定維持原值，補齊正確條件後可從同一入口續辦。附 UI、實際綁定與設備數。

| 實測操作 | 實際結果與證據 |
| --- | --- |
| 選擇已移走的 ZIP | 準備入口拒絕，訊息為「找不到 Chrome 離線 ZIP。請從同一份發布資料夾重新選取。」原配置摘要不變。[missingZip](./evidence/observations.json) |
| 輸入協議不符的插件 | 助手拒絕測試夾具並提示選擇與後端相同版本。另用有效測試簽章涵蓋刻意不相容的 ZIP，最終安裝器的 WinForms 明確顯示 `PLUGIN_INCOMPATIBLE` 與重選提示，未建立可載入插件目錄。[助手與固定目錄結果](./evidence/observations.json) · [安裝器協議拒絕畫面](./evidence/installer-form/incompatible-protocol.png) |
| 從已有 A 綁定的專用 Chrome 停用憑證資訊 | 核對頁顯示需啟用 `WebRequestSecurityInfo` 並重開，回報 `certificate-info-unavailable`。再次啟用該能力，改選正確 ZIP，從同一目錄重試，驗證成功，綁定及設備數不變。[拒絕與修復提示](./evidence/a-without-certificate-info.png) · [修復後原插件畫面](./evidence/a-corrected-same-location.png) |

**判定：通過。** 針對缺少 ZIP、協議錯配兩例，Windows 測試適配器開啟最終 EXE 的真實 WinForms，在選檔回傳後呼叫同一個「準備 Chrome 插件」動作。兩例均在載入前停止，視窗提示核對發布者指紋、同版清單、完整 ZIP，以及從哪個按鈕重選。第三例在 Chrome 的實際核對頁顯示修復指示，重試成功。附同一最終 EXE 摘要、控制項顯示的完整文字、畫面及未建立插件目錄的紀錄。[缺少 ZIP 的安裝器畫面](./evidence/installer-form/missing-zip.png) · [WinForms 兩例回執](./evidence/installer-form/cases.json) · [可重跑的 GUI 測試](../../../clients/chrome-plugin/windows-preview/test_error_form.py)

## 獨立重驗與交接

- 在另外兩個空白 Rancher 專案與新 Chrome 設定檔，從同一最終 ZIP 再跑 7 次。再次觀測到 5 次成功、2 次預期拒絕，兩庫授權設備數前後均為 0；兩輪共有 14 次核對。專用測試通道的載入及原生選擇器的一次載入分別記錄。[獨立輪逐次回執](./evidence/independent.json)
- [本機重驗命令與試用步驟](../../../clients/chrome-plugin/windows-preview/README.md) · [兩套真實部署的測試程式](../../../clients/chrome-plugin/windows-preview/test_windows.py) · [Chrome 原生資料夾選擇器與重開測試](../../../clients/chrome-plugin/windows-preview/test_native_load.py)
- 獨立驗收者使用最終 EXE `877698e34b21fef5f5b0800e06f1bc38ebf6d3859824a46307bc6f7bf2abf584` 及本報告的 ZIP，以已安裝入口驗簽、準備插件、核對固定程式及真實本機 Gateway 的 TLS 與部署承諾。[最終兩個檔案的獨立交接回執](./installer-handoff-final.json) · [重驗程式](./recheck_handoff.py) · [先前候選包回執](./installer-handoff.json)
- 本卡驗證公開部署信任與安裝。後續首機授權、管理登入與 item 讀寫按里程碑的相依 Story 驗收。
