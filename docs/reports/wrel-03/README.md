# WREL-03　離線驗證 Windows 安裝器及 Chrome 插件

**2026-12-11，3 SP，Owner 已接受第一波報告，原待驗項保留。** 最終兩包的離線驗簽與三個安裝器拒絕案例通過。AC02、AC03 本機通過。AC01 的乾淨機下載提示仍待驗。測試及封裝都在本機進行，未發布。[原始 Story Card](../../windows-local-preview-release-plan.md#wrel-03離線驗證兩個發布檔案)

**Story 內容。** Owner 在首次執行安裝器前即可用獨立可信的方法核對來源，並能確認稍後載入的插件正是同一發布清單核准的版本。 本卡交付可獨立運行的 Windows Forms 驗證器、安裝器使用的共同驗簽程式、簽署清單、逐件封裝清冊與來源版本。Owner 開啟安裝器前可從可信媒體核對兩檔；安裝器展開插件前以相同規則再次核對。[Owner 圖形操作指引與工程端重跑](../../../tools/windows-preview-release/README.md)

| 最終工程候選 | 位元組 | SHA-256 |
| --- | ---: | --- |
| Windows x64 安裝器 | 32,709,632 | `877698e34b21fef5f5b0800e06f1bc38ebf6d3859824a46307bc6f7bf2abf584` |
| Chrome 離線 ZIP | 1,751,300 | `538f4fddee206d6b915565d64b3c3462bde0313de4b557cb80786e84614ee84b` |

**版本與來源。** `0.1.0-preview.1`，平台 `windows-x64`，協議 `kagishiro-persistent-v1`。工程基底 commit 為 `f5c0ddfb969b7ad4d1f64526f758b1298dcf57be`。簽署時的工作區來源清冊 SHA-256 為 `36b226569ca1df799dd28e6e7370a45f5d38daf2876bad09b4faf0da96d2787a`，清冊包含本波尚未提交的實作。工程驗證器 SHA-256 為 `e10d8029b3e15266fb75aa34a9a9b2297c0691b3cad20f66493334132f4b9b9e`，由獨立驗證目錄執行。測試用發布者憑證指紋在簽署之前登記，私鑰以當前 Windows 使用者的 DPAPI 保護並留在測試工作目錄。[簽署清單](./rc3/release-manifest.json) · [簽章](./rc3/release-manifest.sig) · [公開憑證](./rc3/publisher.cer) · [工作區逐檔來源識別](./rc3/source-lock.json)

## AC01　執行前核對兩檔的發布者與內容

> 以預先核對的發布者指紋及可信驗證器，離線驗清單簽章並重算 EXE 和 ZIP 摘要。兩檔均對回同一版本、來源 commit、平台和相容協議。指引須提供在乾淨 Windows 上可行的圖形核對步驟。記錄 Authenticode 的實際狀態、Windows 顯示的發行者與提示。[D11 驗收口徑](../../d11-stage1-release-trust-test-checklist.md)

**判定為證據不足。** 在 Windows 11 24H2 x64 本機，將最終兩檔、公開材料、先前登記的指紋和獨立驗證器放入全新測試目錄，建立單次 Windows AppContainer。實際程序權杖回報 AppContainer = 1、能力數 = 0。驗證器在此網路受限環境完成 RSA-3072／SHA-256 的清單驗簽及 EXE／ZIP 的重新雜湊，退出碼 0。測後已移除該 AppContainer。本機使用 WinForms 的實際按鈕另重做正／負案例，畫面列出發布版、平台、協議、基底 commit、來源清冊及兩個摘要。[零網路能力程序回執](./rc3/offline-appcontainer.json) · [正確雙包的畫面](./rc3/valid-window.png) · [更動 EXE 遭拒畫面](./rc3/altered-exe-window.png)

Windows 回報 EXE 的 Authenticode 狀態為 `NotSigned`、簽署發行者空白。Explorer 的檔案描述是「Kagishiro Windows Local Preview」，公司欄位空白。受測檔案在本機編譯，沒有下載來源標記。已實測的圖形提示來自獨立驗證器；在另一套乾淨 Windows 上由 Owner 從實際分發媒體收件、以 Explorer 開啟時看見的系統提示尚待見證。複驗時記 Windows 版本、檔案來源標記、發行者與畫面；若系統阻擋，記錄受阻主機條件。這項缺口不影響上述本機離線驗簽觀測。[Windows 與 Explorer 屬性](./rc3/windows.json)

## AC02　篡改、清單錯誤及版本錯配均在載入前拒絕

> 各準備一份內容更動的 EXE、ZIP，另測清單簽章不符及混用不相容版本。執行前由可信驗證器拒絕已更動的 EXE 或簽章不符的清單；用已驗的安裝器選擇已更動的 ZIP、簽章不符的清單或不相容的插件時，三例都在載入插件前停止。附原始與更動摘要、判定步驟及拒絕後的狀態。

**判定為通過。** 每個案例使用獨立資料夾。先核對正常 EXE 才啟動它進行三次安裝器測試。測試驅動呼叫與 GUI 選檔共用的 `VerifyPlugin` 入口。接收端從仍開啟的同一個 ZIP 檔案控制代碼核對摘要及內部版本，再把這批位元組複製到專用目錄並向展開程序交付簽章清單指定的摘要。[最終六案、原始及更動摘要與安裝器回執](./rc3/cases.json)

| 案例 | 獨立驗證器 | 實際安裝器結果 |
| --- | --- | --- |
| 正常兩檔 | 簽章、兩摘要、相容協議相符 | 共享閘門產生一份已核對的 ZIP |
| EXE 最後一個位元組更動 | `SETUP_DIGEST_MISMATCH`，停止 | 異動 EXE 未執行 |
| ZIP 最後一個位元組更動 | `PLUGIN_DIGEST_MISMATCH` | exit 1 |
| 清單配上已更動的簽章 | `MANIFEST_SIGNATURE_INVALID` | exit 1 |
| 測試發布者有效簽署一個內含錯誤協議的 ZIP | `PLUGIN_INCOMPATIBLE` | exit 1 |
| 用未預先登記的發布者指紋 | `SIGNER_PIN_MISMATCH` | 共享閘門拒絕 |

三個安裝器拒絕案例的空白目錄最後各只有 `last-operation.json`，沒有插件、WASM 或暫存 ZIP。每條負例保存原包、變體的雜湊及實際錯誤碼。首輪用合成 PE／ZIP 驗簽署契約，其後在每次安裝器變更時分別重跑；本表採最終位元組。[最早的測試檔](./fixture-results/cases.json) · [首輪實際安裝器](./packaged/cases.json) · [第二輪安裝器](./final/cases.json)

## AC03　封裝清冊、依賴及敏感材料篩查

> 對最終封裝輸出逐件比對必需的映像、宿主工具、插件與 WASM；列出依賴版本、授權與最低環境，確認無測試 Vault、舊專案路徑、私鑰、權杖或短效碼。附實際檔案清冊、去敏掃描結果與支援矩陣。Windows 阻擋執行時記錄受阻配置；通過測試不得要求關閉 Windows 安全防護。

**判定為通過（本機實際交付構件）。** 本輪直接依 PE 的 CLR 資源目錄取出實際內嵌 ZIP，核對 **687 個 stack 檔案、41 個插件 ZIP 成員、6 個 OCI 普通檔案及解開後 729 個 Linux 根檔案系統普通檔案**。核對 OCI 內容摘要與 `linux/amd64`，插件 ZIP 的所有檔案與其內部清冊相符。31 個 Windows 執行檔與程式庫均與本機受測 Python 安裝相應檔案逐位元組一致。根檔案系統的 713 個 Ubuntu 檔案亦與原始 Ubuntu WSL 本機檔案逐一相符，對回 24 個精確套件版本和 19 份相異的原始 copyright，這些文字已收入最終 EXE。[實際封裝稽核](./rc3-inventory/payload-audit.json) · [每個成員的長度及 SHA-256](./rc3-inventory/packaged-files.json.gz) · [Ubuntu 套件出處](../../third-party/windows-preview/oci-provenance.json) · [Ubuntu 授權文字](../../third-party/windows-preview/oci-notices.txt)

| 成分 | 已取得的版本及授權識別 | 證據／剩餘範圍 |
| --- | --- | --- |
| Kagishiro 安裝及插件程式 | 上述候選版，專案 Apache-2.0 | EXE 及插件均包含專案授權 |
| Linux `authority`、Chrome `pair.wasm`、Go JS 橋接與 scrypt | Go 1.26.5、scrypt-js 3.0.1 及各 Go module 的固定版本、各自授權 | EXE 與插件內配對第三方聲明逐位元組相符。[13 個元件與授權](../../third-party/windows-preview/pairing-notices.txt) |
| Linux 映像及原生程式庫 | 固定 OCI manifest `ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b`，Ubuntu CPython 3.14.4、cryptography 46.0.5 等 24 套件 | 全部 713 個檔案都有已安裝套件、確切版本及 Debian／Ubuntu 授權文件對照 |
| Windows CPython 與隨附程式庫 | CPython 3.12.10（PSF）、OpenSSL 3.0.16（Apache-2.0）、SQLite 3.49.1（public domain）、zlib 1.3.1（zlib）、libffi ABI 8（MIT）、Microsoft VC Runtime 14.42.34438.0（Microsoft Distributable Code） | PE 版本及逐檔摘要已登記，實際入包的 Windows Python LICENSE.txt 亦有 Windows 特別條款及 libffi 授權文字。[宿主檔案識別](./rc3/windows.json) |

**Windows libffi 的版本識別範圍。** 已驗入包的 Windows Python 授權檔 SHA-256 為 `e502c6b880ff58d614901495a9009c136539cd0b1e2a2abb8fc00b934c203419`，其中第 283–321 行說明 Microsoft Distributable Code 條件，第 366 行起為 libffi 授權。Windows libffi 的供應構件可精確辨識為 CPython 3.12.10 x64 隨附的 `libffi-8.dll`，SHA-256 為 `eff52743773eb550fcc6ce3efc37c85724502233b6b002a35496d828bd7b280a`。該檔無 ProductVersion，本機資料僅能證明 ABI 8。本卡按實際供應版本、ABI、授權文字與實檔摘要核對此構件。其獨立上游釋出號未能證實，日後可用與實檔相符的上游來源清單補充。

**篩查結果。** 對實際 PE、內嵌資源、插件和解開的 Linux 檔案逐一掃描；已序列化 PEM 私鑰、結構化權杖、已發出的驗證碼欄位、具體測試 Vault 綁定、SQLite 資料檔、這台主機的工作／使用者絕對路徑與敏感狀態檔名共七類指標，均零命中。各指標都有刻意種入的陽性對照。結果涵蓋這七類可辨識格式，未推論任意位元組都無秘密。[篩查範圍、陽性對照及結果](./rc3-inventory/payload-audit.json)

**最低試用配置與支援矩陣。** Windows 11 x64、已初始化的 WSL 2／Rancher Desktop Moby／Compose、桌面 Chrome 且允許在專用設定檔載入擴充套件。本機驗證器使用 .NET Framework 4.8 相容 API；實測 Windows build 26100，登錄的 Framework release 值為 533509。單獨核對簽章僅需可信驗證器、核准指紋、簽署清單與兩包，AppContainer 證據涵蓋無網路能力。公司政策禁止載入、下載帶來的 SmartScreen 系統提示、另一台乾淨 PC 的獨立見證及正式簽署身分留待相符環境再驗。

**審閱紀錄。** 技術判定為兩條通過，Owner 已接受報告，AC01 的另一台乾淨 Windows 真實系統提示仍待驗。可先看 AC02 的三個安裝器實測拒絕及 AC01 的真實離線讀檔結果。
