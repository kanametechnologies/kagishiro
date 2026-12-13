# 本機 stack 里程碑與 macOS 一鍵試用包

2026-12-09 依 Owner 指示登記。**目前優先交付可獨立運行的本機 stack。** 里程碑完成前，開發與驗收使用本機元件及合成資料；雲服務、1Password、外部身分服務、真實簡訊及 Email 投遞均後排。SP06-10 AC02 的 1Password 與 macOS「密碼」實際試匯分列待驗。這兩項留待里程碑之後，不阻擋本機驗收。

| 交付順序 | Owner 要拿到的結果 | 驗收證據 |
| --- | --- | --- |
| 1．本機 stack | 單一 Owner 能在本機跑後端、持久卷、管理後臺與備份還原。日常路徑及測試驗證因素都能在本機完成。 | 從空白部署啟動；用 Master Password 登入管理後臺；透過授權客戶端新增、修改、重讀項目及附件；容器重建後仍可讀，隔離主庫可從備份還原。 |
| 2．Windows 本機試用交付（六份報告已接受） | Owner 用 Windows 安裝器建立自己的 Rancher stack，從獨立 ZIP 離線載入 Chrome 測試插件。 | 乾淨 PC 斷網安裝、Master Password 管理登入、同庫新增／修改／重讀及保留卷重建，核對交到 Owner 手中的兩個摘要。[Windows Release 計畫](../windows-local-preview-release-plan.md) |
| 3．Mac 試用交付（暫緩） | 在本機 stack 完成後交付一個 macOS 一鍵安裝包，內含可在 Mac 運行的後端 stack、本機必要配置及 Chrome 客戶端插件。安裝器給出管理入口與插件載入方式。 | 記錄支援的 macOS 版本、CPU 架構、容器執行環境及 Chrome 版本。安裝包附摘要。用包內元件啟動、核對管理登入、插件連線至同一部署，以及保留既有資料重啟的結果。 |
| 4．Owner Mac 人工驗收 | Owner 在自己的 Mac 安裝該包、載入隨附的 Chrome 插件，以自己的 Master Password 登入本機管理後臺並試用。 | 獨立記錄實機版本、安裝結果、管理會話與插件操作；由 Owner 決定是否接受。 |

**本機管理登入。** Master Password 在可信客戶端輸入；本機後端須驗證 Owner 的授權證明、簽發管理會話並保護管理 API。驗收需包含錯誤密碼及未登入直接存取管理 API 的拒絕結果。本機實作不得依賴雲端 SSO；如使用自架身分元件，必須隨本機 stack 提供。管理登入與重置密碼／MFA 是不同操作，既有敏感操作的再次確認仍適用。[平台 SSO 與重置備忘錄](./device-management-portal-sso-and-reset.md)

**目前狀態。** Sprint 06 已驗收本機資料路徑。Sprint 07 已從空白部署實測 Master Password 管理登入、兩個 Chrome 設定檔的同庫讀寫、保留卷重建及四版隔離還原，四條 AC 通過。Owner 已接受整合報告，Sprint 07 結案。macOS 實機及 Chrome BFCache 實際命中繼續待驗。macOS 安裝包及 Owner 實機見證各自交證。[本機整合報告](../reports/sp07-int/README.md) 2026-12-13 Owner 已接受 Windows 安裝器與 Chrome 離線插件的[整合報告](../reports/wrel-int/README.md)。乾淨 Windows 斷外網安裝及人工見證仍待驗，尚未放行 RC 或發布。Sprint 08 的 Mac 試用包保留為該 Sprint 的第一個獨立交付，排程暫緩。目標 Mac 的實際版本、制品信任與 Chrome 載入條件列入打包及實機驗收。[Sprint 06 結案](../sprint-06-stories.md) · [Sprint 07 缺口盤點與驗收卡](../sprint-07-stories.md)

**Chrome 設定檔與 Mac 待驗。** 2026-12-10 Owner 已接受 SP07-01 至 SP07-07 的本機報告。本機受測 Chrome 158 使用獨立使用者資料目錄、信任該部署的 CA 並啟用 `WebRequestSecurityInfo`。Mac 實機須驗證該版 Chrome 的憑證讀取能力、CA 信任、插件載入與設定檔重開後的設備身分。此項列待驗。[Chrome 綁定證據](../reports/sp07-02/README.md)
