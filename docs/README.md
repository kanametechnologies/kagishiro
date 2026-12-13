# Kagishiro 規格與驗證計畫

Kagishiro 是由單一 Owner 在自己的雲端或設備上運行的開源密碼管理器。Kaname 不提供代管、技術支援或人工恢復。Sprint 07 已結案。Owner 已接受本機 Rancher 與 Chrome 整合驗收報告。Owner 已接受 Windows 本機 Rancher 安裝器與 Chrome 測試插件離線包的計畫。macOS Sprint 08 暫緩。macOS 實機與 Chrome BFCache 實際命中仍待驗。

專案原創程式、規格文件及 IaC 採用 **Apache License 2.0**（SPDX 識別碼 `Apache-2.0`）。第三方材料依各自授權及聲明散布。[專案 LICENSE](../LICENSE) · [Apache 官方原文](https://www.apache.org/licenses/LICENSE-2.0.txt)

| 文件 | 閱讀重點 |
| --- | --- |
| [Windows 本機試用版里程碑 Release 計畫](./windows-local-preview-release-plan.md) | Owner 已接受 WREL-01 至 05 與 WREL-INT 共六份報告。乾淨 Windows PC 安裝、整機斷網與 Owner 見證仍待驗。 |
| [WREL-INT Windows 整合驗收](./reports/wrel-int/README.md) · [離線操作與見證表](./reports/wrel-int/owner-guide.html) | 同一對 preview.3 工程包從空白部署完成首機、管理登入、插件讀寫、保留卷重建和主庫隔離後逐版還原。AC02／03 本機通過，AC01 部分待驗，尚未放行 RC。 |
| [WREL-01 Windows 安裝器](./reports/wrel-01/README.md) · [WREL-02 Chrome 離線插件](./reports/wrel-02/README.md) · [WREL-03 發布檔驗簽](./reports/wrel-03/README.md) | Owner 已接受第一批三份報告，原有實機與人工見證繼續列待驗。各卡列出 AC 原文、最終受測檔案、觀測證據與仍缺的實機條件。 |
| [WREL-04 首機授權與管理登入](./reports/wrel-04/README.md) · [WREL-05 中斷續裝與資料保留](./reports/wrel-05/README.md) | Owner 已接受第二批兩份報告。可逐條審閱首機續辦、管理登入時限，以及原設備在容器重建與解除安裝再裝回後讀取同一筆 v2 的證據。 |
| [SP07-INT 本機 Rancher 與 Chrome 整合驗收](./reports/sp07-int/README.md) | 從空白 Vault 追到雙設備讀寫、保留卷重建與隔離主庫後的四次授權還原。附操作指引、原始回執與離線複核工具。 |
| [Sprint 07 結案與八張 Story Card](./sprint-07-stories.md) | Owner 已接受八份驗收報告。本輪驗收 Master Password 管理登入與 Chrome 在同一個 Vault 新增、修改、讀回 item，並列出 macOS 安裝包可沿用的交付。 |
| [SP07-01 管理登入](./reports/sp07-01/README.md) · [SP07-02 Chrome 部署綁定](./reports/sp07-02/README.md) · [SP07-03 item 格式互通](./reports/sp07-03/README.md) | Owner 已接受首波三份報告，放行 SP07-04。各含 AC 原文、實測結果與獨立重跑證據；02 另列 Chrome 158 原廠預設與啟用憑證資訊後的結果。 |
| [SP07-04 Chrome 首機與加入既有 Vault](./reports/sp07-04/README.md) | 空白部署註冊與中斷續辦、SP06 原 v1 配對讀回、Chrome 重開與設定檔隔離。Owner 已接受三條 AC 的本機驗收報告，macOS 實機待驗。 |
| [SP07-05 管理後臺登入](./reports/sp07-05/README.md) · [SP07-06 登入項目與安全筆記](./reports/sp07-06/README.md) · [SP07-07 文件與版本化附件](./reports/sp07-07/README.md) | 本機 Rancher 與 Chrome 的三份單卡報告。Owner 已接受三份報告並放行整合。macOS 實機與 Chrome BFCache 命中繼續列待驗。 |
| [Sprint 06 結案看板與 Story Card](./sprint-06-stories.md) | Owner 已接受兩批本機交付，涵蓋 Rancher 常駐後端、備份與空白卷還原、完整項目、附件與資料攜出。[SP06-INT1 報告與離線試用包](./reports/sp06-int1/README.md) |
| [SP06-05 完整項目](./reports/sp06-05/README.md) · [SP06-06 版本附件](./reports/sp06-06/README.md) · [SP06-07 手動加密備份](./reports/sp06-07/README.md) | Owner 已接受第二批首波的三份本機 Rancher 報告，採用本機單檔上限 100 MiB，含雙設備比對、逐版五秒清冊、敏感操作拒絕與排程備份證據。 |
| [SP06-08 永久刪除與保留副本](./reports/sp06-08/README.md) · [SP06-09 整庫加密匯出與離線驗真](./reports/sp06-09/README.md) | Owner 已接受這兩份報告。08 逐份記錄刪除後誰還能讀哪一版。09 核對所有有效項目的最新版本與附件，列出來源停機、匯出中斷及驗真失敗的結果。 |
| [本機 stack 里程碑與 Mac 一鍵交付](./memos/local-stack-macos-milestone.md) | 本機完成前的外圍服務限制、Mac 後端與 Chrome 插件、Master Password 管理登入、Owner 實機驗收。 |
| [SP06-INT2 本機整合驗收報告](./reports/sp06-int2/README.md) | Owner 已接受。空白部署、兩台授權設備、24/24 版隔離還原、手動與排程快照、刪除後各副本及加密匯出驗真。1Password 與 macOS「密碼」的實際匯入持續待驗。 |
| [SP06-10 目標匯入驗收](./reports/sp06-10/README.md) | 本機 Rancher 合成 Vault 的兩份 CSV、逐欄比對、明文清理與目標環境證據。Owner 已接受報告，1Password 與 macOS「密碼」的實際匯入分列待驗。 |
| [設備管理 Portal 的平台 SSO 與重置備忘錄](./memos/device-management-portal-sso-and-reset.md) | 必要、非緊急。涵蓋 AWS、VPS、本地登入及兩種重置操作，待前後端可整合後實作。 |
| [Sprint 05 結案看板與 Story Card](./sprint-05-stories.md) | Owner 已接受全部九份 Story 報告。[SP05-INT 整合驗收](./reports/sp05-int/README.md)兩輪均確認同一撤銷事件的五條路徑生效。[SP05-03 AC01](./reports/sp05-03/README.md) 的實體開機與休眠／喚醒證據繼續列待驗。 |
| [Sprint 04 結案功能清單](./sprint-04-implementation-checklist.md) | 可在本機操作的功能、F01–F28 與 S01–S08 的實作證據，以及仍缺的產品流程與驗收環境 |
| [本機網頁測試平台與啟停指引](../core/infra/local/web-demo/README.md) | 直接用一般瀏覽器設定 Master Password、查看、新增與修改登入項目，資料保存於專屬的本機加密測試庫 |
| [Project Context v0.2](./project-context-v0.2.md) | 原始專案背景、安全原則與部署範圍 |
| [MVP Requirement Specification](./mvp-requirements.md) | P0 功能、強制安全要求與驗收條件 |
| [MVP Security Architecture Specification](./mvp-security-architecture.md) | 信任邊界、四道存取關卡與設備生命週期 |
| [MVP System Architecture Specification](./mvp-system-architecture.md) | 模組職責、資料流與首版 AWS 部署 |
| [Architecture Decision Register](./architecture-decision-register.md) | D01–D11 的候選方案、相依性、驗證證據與決策順序 |
| [MVP 驗證總計畫](./mvp-validation-master-plan.md) | 六階段執行順序、P0／安全要求與信任邊界對照、E01–E10 交付物及各決策的定案缺口 |
| [MVP 敏捷實作計畫](./mvp-agile-implementation-plan.md) | 11 個 Sprint 的交付順序、開工前的 Story 與估點規則、逐條 AC 驗收及每輪整合測試 |
| [Sprint 01 Stories 與逐條驗收表](./sprint-01-stories.md) | 七張可獨立測試的交付 Story、一張 Integration Story、各自點數與證據欄 |
| [SP01-INT 整合驗收報告](./reports/sp01-int/README.md) | 快照讀取、鎖定交付與替換拒絕三項實測及重跑入口 |
| [Sprint 02 Stories 與整合計畫](./sprint-02-stories.md) | 8 張 Story、相依順序及驗收條件。[本地入口](./reports/sp02-07/README.md)與[瀏覽器／恢復整合](./reports/sp02-int/README.md)已完成獨立重跑 |
| [Sprint 03 Stories 與驗收](./sprint-03-stories.md) | 2026-12-03 結案。Owner 已接受五張卡共 19 SP，十條 AC 均有本地實測與獨立重跑 |
| [Sprint 04 第一個交付與 Story Card](./sprint-04-stories.md) | Owner 已接受四張 Story 共 14 SP。本批四份報告均已接受，SP04-INT1 AC01 獨立人工見證待驗。[整合報告與本機試用包](./reports/sp04-int1/README.md) |
| [Sprint 04 第二個交付與 Story Card](./sprint-04-backup-restore-stories.md) | 9 張卡共 30 SP。Owner 已接受 [04 主庫交易](./reports/sp04-04/README.md)、[05 備份目的地](./reports/sp04-05/README.md)、[10 五秒判讀器](./reports/sp04-10/README.md) 及 [06 授權唯讀還原](./reports/sp04-06/README.md)、[07 自動補傳](./reports/sp04-07/README.md)、[08 版本附件](./reports/sp04-08/README.md) 六份報告，以及 [09 儲存與備份狀態](./reports/sp04-09/README.md)、[11 可信歷史比較](./reports/sp04-11/README.md)。Owner 於 2026-12-06 接受 [INT2 本機整合報告](./reports/sp04-int2/README.md)，Sprint 04 結案。 |
| [SP04-01 Rancher 部署](./reports/sp04-01/README.md) · [SP04-02 密文 API](./reports/sp04-02/README.md) · [SP04-03 瀏覽器編輯](./reports/sp04-03/README.md) | 三份報告各含三條 AC 原文、各層觀測、正式紀錄與獨立重跑證據 |
| [SP03-01 核准報告](./reports/sp03-01/README.md) · [SP03-02 提交報告](./reports/sp03-02/README.md) | Owner 已接受兩份報告，四條 AC 的本地實測與獨立重跑證據可逐項查閱 |
| [SP03-03 並行註冊與中斷重試](./reports/sp03-03/README.md) | 同一請求重送、兩台設備競爭、提交前中斷和提交後遺失回覆，兩條 AC 通過，Owner 已接受 |
| [SP03-04 瀏覽器首機註冊](./reports/sp03-04/README.md) · [SP03-INT 首機與四道關卡整合](./reports/sp03-int/README.md) | Chrome、Firefox 從空白部署取回第一筆資料、查回遺失回覆的提交結果，逐道驗證密文與明文收件。四條 AC 本地通過，Owner 已接受 |
| [SP02-01 可攜密文與金鑰](./reports/sp02-01/README.md) · [SP02-03 新設備發碼前證明](./reports/sp02-03/README.md) · [SP02-05 AWS 入口本地驗收](./reports/sp02-05/README.md) | 首批三張 Story 的 AC 原文、觀測結果、原始證據與重跑方式，供 Owner 分別審閱 |
| [SP02-02 瀏覽器密文互通](./reports/sp02-02/README.md) · [SP02-04 雙通道核驗](./reports/sp02-04/README.md) · [SP02-06 設備持有證明](./reports/sp02-06/README.md) | 第二批各張 Story 的 AC 原文、實測判定、拒絕案例與重跑證據 |
| [SP01-01A 詳細驗收報告](./reports/sp01-01a/README.md) | 四款瀏覽器的設備證明、收件結果、Firefox 自動選檔限制、原始證據與固定套件 |
| [SP01-01B 設定檔副本](./reports/sp01-01b/README.md) · [SP01-01C 瀏覽器同步](./reports/sp01-01c/README.md) · [SP01-01D 鎖定與重啟](./reports/sp01-01d/README.md) | 四款瀏覽器逐條 AC 的實測、原始證據及待驗項目 |
| [SP01-02 Vault 快照](./reports/sp01-02/README.md) · [SP01-03 備份配置](./reports/sp01-03/README.md) · [SP01-04 離線驗簽](./reports/sp01-04/README.md) | 三張並行 Story 的逐條驗收、重跑入口與適用範圍 |
| [D05 瀏覽器金鑰保護與生命週期驗證計畫](./d05-browser-key-lifecycle-validation.md) | Chrome、Firefox、Edge、Brave 的能力矩陣與實測要求 |
| [D05 第一階段測試清單](./d05-stage1-browser-test-checklist.md) · [證據紀錄表](./d05-stage1-evidence-record.md) | 四款瀏覽器各九項操作、通過條件、E03／E08 取證及候選 A／B 比較 |
| [D01 密碼協議與金鑰生命週期驗證計畫](./d01-cryptographic-protocol-key-lifecycle-validation.md) | 金鑰持有人、輪替、恢復與失陷情境 |
| [D01 第二階段金鑰生命週期測試清單](./d01-stage2-key-lifecycle-test-checklist.md) · [證據紀錄表](./d01-stage2-evidence-record.md) | 比較兩案的產生、定向交付、輪替與免 Kit 恢復，按 V01–V07 追溯 D05、D09 證據 |
| [D02 部署信任與首台設備註冊驗證計畫](./d02-deployment-trust-first-device-validation.md) | Owner 核對部署、首台單次授權、過期與重放、並行及中斷後的唯一結果 |
| [D02 第三階段首台註冊測試清單](./d02-stage3-first-device-test-checklist.md) · [證據紀錄表](./d02-stage3-evidence-record.md) | 比較管理端發起與設備提出兩案，追查部署身分、首台公鑰、授權期限、並行提交與回覆遺失後的唯一結果 |
| [D03 設備配對與撤銷驗證計畫](./d03-device-pairing-revocation-validation.md) | 新設備主密碼與雙通道驗證、舊設備核對公鑰、撤銷生效點及離線副本的處置 |
| [D03 第四階段設備配對與撤銷清單](./d03-stage4-pairing-test-checklist.md) · [證據紀錄表](./d03-stage4-evidence-record.md) | 新設備批准、受保護交付、撤銷、在途操作與遺失替換的 E05／E06 驗收條件 |
| [D04 使用者身分與設備持有證明驗證計畫](./d04-identity-device-proof-validation.md) | DPoP 與獨立設備證明、OIDC／MFA 的驗證責任，以及權杖複製、重放、續期與撤銷 |
| [D04 第三階段身分與設備證明測試清單](./d04-stage3-identity-device-proof-test-checklist.md) · [證據紀錄表](./d04-stage3-evidence-record.md) | 以同一 Owner 的兩台設備比較 DPoP 與每實例 mTLS，逐層核對 MFA、會話與公鑰綁定、跨入口重放、續期及撤銷 |
| [D06 記錄完整性與可信歷史驗證計畫](./d06-record-integrity-trusted-history-validation.md) | 設備版本狀態與獨立檢查點、並行衝突、舊資料重放及全設備遺失後可驗證的歷史 |
| [D06 第三階段測試清單](./d06-stage3-record-integrity-test-checklist.md) · [E09／E07 證據紀錄表](./d06-stage3-evidence-record.md) | 以同一段並行改寫、刪除與撤銷歷史比較兩個候選，核對全失換機及明示還原舊快照的資料與授權 |
| [D07 搜尋與表單策略驗證計畫](./d07-search-form-strategy-validation.md) | 無持久快取的搜尋比較、來源與頁框核對、填寫意圖及儲存與更新的版本條件 |
| [D07 第四階段搜尋與表單清單](./d07-stage4-search-form-test-checklist.md) · [證據紀錄表](./d07-stage4-evidence-record.md) | 搜尋 A/B、來源與 Frame、逐次授權、條件更新及故障狀態的 E08／E09 驗收條件 |
| [D08 入口、部署准入與配置漂移驗證計畫](./d08-ingress-admission-drift-validation.md) | AWS Gateway／WAF／Edge 比較、原始後端隔離、啟用關口及 Owner 封鎖與恢復 |
| [D08 第二階段入口與准入測試清單](./d08-stage2-ingress-admission-test-checklist.md) · [證據紀錄表](./d08-stage2-evidence-record.md) | 三種入口配置、後端隔離與四道關卡、兩次准入、漂移告警及 Owner 分段重開 |
| [D09 備份與恢復驗證計畫](./d09-backup-recovery-validation.md) | 全設備遺失與整個部署遺失時的自助恢復、備份完整性及離線猜測風險 |
| [D09 第一階段恢復測試清單](./d09-stage1-recovery-test-checklist.md) · [證據紀錄表](./d09-stage1-evidence-record.md) | 原部署換機與跨帳戶還原的資料準備、雙通道驗證、原密碼逐筆比對及兩份 E07 紀錄 |
| [D10 備份可用性、災難復原、旅行延遲與費用驗證計畫](./d10-backup-availability-dr-latency-cost-validation.md) | 雲端、VPS 與本地的 99.99%、逐版 5 秒、異構備份、跨區效能與費用 |
| [D10 第一階段配置與測試清單](./d10-stage1-deployment-test-checklist.md) · [證據紀錄表](./d10-stage1-evidence-record.md) | 三種部署的流量假設、99.99% 月報、逐版 5 秒還原、旅行讀寫及跨區費用對帳 |
| [D11 發布與供應鏈安全驗證計畫](./d11-release-supply-chain-validation.md) | 擴充套件、IaC 與更新的來源及簽章，Kaname 停運後的獨立運作與恢復 |
| [D11 第一階段制品與渠道測試清單](./d11-stage1-release-trust-test-checklist.md) · [證據紀錄表](./d11-stage1-evidence-record.md) | Owner 驗簽、正式渠道及區域矩陣、停運留存清冊與三場恢復演練 |

Project Context v0.2 保留原始提案。關於 Master Password 的四種用途、Vault 項目類型、IaC 內建備份、備份服務至少 99.99% 的目標及 Kaname 的支援範圍，以後續 MVP 需求為準。F20／F21 的目標是讓 Owner 在原密文及受保護的 Vault Key 仍可取得時，憑原 Master Password 與預先登記的手機簡訊及 Email，在新設備取回原有密碼，無須另存 Recovery Kit。D01／D09 的協議與安全取捨仍待驗證。
