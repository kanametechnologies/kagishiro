# WREL-03　Windows 離線驗證器

## Owner 在測試 PC 上如何核對

1. 先從你已信任的途徑取得獨立的 `Kagishiro-Verify.exe`、本輪核准的發布者憑證 SHA-256 指紋與版本。本輪採單一工程用測試憑證。核對軟體只用 Windows 內建 .NET Framework 與圖形介面。驗證器本身必須先受信，從未知下載檔執行它無法建立信任。
2. 將 Windows 安裝器、Chrome ZIP、`release-manifest.json`、`release-manifest.sig` 及公開 `publisher.cer` 放在同一目錄。保留檔名，可斷開外網。從上述獨立途徑雙擊驗證器，輸入事先核對的指紋，點「選取清單…」後點「核對兩個發布檔案」。
3. 看到通過時核對 windows-x64、預期版本與協議、EXE 和 ZIP 的摘要。核對完成後保留檔案在自己的專用目錄，從同一位置開啟已核對的 EXE。若任何檔案更動或改從其他位置取得，須再次核對。顯示停止時記錄畫面的原因，重新取得正確材料。
4. 在 Windows 檔案總管對 EXE 選「內容」，查看檔案描述及數位簽章資訊。本輪實測 EXE 的 Authenticode 狀態與 Windows 發行者欄位見隨附報告。下載來源、群組原則和主機信任狀態會影響實際提示。如果 Windows 阻擋，保留提示及該版本資訊以供審閱。
5. 安裝器選插件時再次選取該清單並使用獨立指紋。安裝器先核對該份 EXE、清單、ZIP 與 ZIP 內的協議，再以已驗的位元組及簽署摘要進入插件準備流程。每張卡使用的適用版本及限制以該次報告為準。[本輪驗收與公開證據](../../docs/reports/wrel-03/README.md)

## 發布者與驗收者重跑

所有命令都用於工程端，供驗收者重建工具。Owner 的核對流程使用前述 GUI。用預先審閱過的來源在可信的 Windows 工作站執行 `build.ps1 -OutputDirectory <獨立驗證器輸出目錄>`。將該檔與核准指紋透過可信的獨立交接方式交給驗收者。本輪軟體用 Windows .NET Framework C# 編譯，不需在 Owner PC 建置。每次編譯的二進位摘要應以實際交付檔為準。

1. 在已安裝 Python、pywin32、cryptography 的 Windows 工程主機，從儲存庫根目錄執行 `python -B tools/windows-preview-release/issuer.py enroll <工程端私人目錄>`。目錄內的私鑰用 Windows CurrentUser DPAPI 保護，只用於本機合成測試。只把公開指紋與公開憑證交給受測者。
2. 將兩個完成的包放進新的候選目錄。`issuer.py lock <候選目錄>/source-lock.json` 記錄指定工作區輸入的逐檔 SHA-256 與基底 commit。`issuer.py sign <工程端私人目錄> <候選目錄> <候選目錄>/source-lock.json` 核由該測試者授權及兩包摘要，產生簽署的清單。每一輪重簽保留先前證據。
3. 用同一 Python 執行 `test_gate.py <工程端私人目錄> <候選目錄> <新證據目錄> --gui --installer`。先將獨立驗證器放入工程端私人目錄。測試只啟動已核對的原始安裝器，另外測改動的 EXE、改動的 ZIP、錯誤簽章、已簽的不相容協議和未核准的發布者。正／負 GUI 圖來自對實際 WinForms 按鈕的自動操作。
4. 用 `audit.py <候選目錄> <清冊目錄>` 直接解析 PE 中的資源、ZIP 與 OCI 層，產生逐檔摘要與篩查報告。`test_offline.py <工程端私人目錄> <候選目錄> <結果檔>` 建立單次 Windows AppContainer，核對實際程序權杖中的零個網路能力、驗簽結果，然後清理測試設定檔。`windows-evidence.ps1 -ReleaseDirectory <候選目錄> -EvidenceFile <結果檔>` 記錄 Explorer 檔案屬性與 Authenticode。

發布物清冊簽章涵蓋原始 UTF-8 位元組，演算法採 RSA PKCS#1 v1.5／SHA-256，工程憑證為 RSA-3072。驗證器核對事前登記的憑證 DER SHA-256、憑證效期及實際簽章，再比對版本、協議、平台、檔名、大小、位元組摘要和插件內部 metadata。離線核對使用本機時鐘，不查線上撤銷。正式發布者的憑證生命週期另依 D11 登記。
