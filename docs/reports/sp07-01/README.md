# SP07-01　本機後端驗證 Master Password 管理登入

**3 SP · AC01、AC02、AC03 本機技術驗收通過，Owner 已接受本報告。** 2026-12-10，在兩個全新單一 Owner 的本機 Rancher 部署，以原 Master Password 在可信客戶端完成有期限、限用途的確認。原管理頁成功取得一次管理會話，並讀到同一個 Vault 的設備清單。錯誤密碼、錯置授權及其他拒絕案例均無設備資料交付。[原 Story](../../stories/sprint-07/sp07-01.md) · [逐案機器證據](./acceptance.json)

**這張 Story 在做什麼。** 作為單一 Owner，我要讓本機後端只在確認這一次管理登入的身分、設備及密碼證明後才簽發管理會話。交付管理登入與查詢目前設備的 API，以及可獨立重跑的本機協議測試。本次新增可接到既有常駐 backend 的管理模組、由已註冊首機明確綁定操作公鑰的安裝入口、可信 CLI 及可重跑的協議驗收。原頁發起、插件簽署、原頁領取三個角色分開。供 Owner 操作的管理畫面由 SP07-05 驗收。[API 與使用指引](../../../core/infra/local/management-login/README.md)

**環境與資料。** 正式輪為 `kg-sp0701-b7359308bce7` 和 `kg-sp0701-6ed047cf0013`，Rancher Desktop WSL／Moby 29.1.3、固定 SP06 映像、兩個獨立 Vault 及回環 HTTPS 埠。每個 Owner 首機都經實際註冊。主專案額外準備一台「已配對但未綁定管理金鑰」的合成設備，使其通過真正的身分與日常會話流程後再驗管理拒絕。單卡以可信 CLI 驅動真實 Gateway，兩個管理端身分各有自己的客戶端狀態。時限透過專用測試入口推進後端管理時鐘，TLS、OIDC、MFA 與 DPoP 仍由實際服務驗證。每案只保留識別、摘要、狀態及計數；本輪兩個專案的容器、卷及網路均已清理。

## AC01　只有本次合法確認能簽發管理會話｜通過

> 具有效本機 Owner 身分、所需 MFA 及已授權設備時，用原 Master Password 在可信端解開操作金鑰，回應只適用本次管理登入的挑戰。後端核對部署、Vault、Owner、設備、用途、發起會話、期限及單次使用，僅簽發一個可讀取本部署設備清單的管理會話。列出實際檢查欄位、受理事件與查詢回執。

**實測結果。** 原頁取得公開 request 及 Secure／HttpOnly 的原頁 cookie，另在頁面記憶體持有每次登入各自的隨機值。本機 Owner 以既有身分及 MFA 開日常設備會話；當次 DPoP 驗證後，後端把協議版、部署、來源、Vault、Owner、設備、公用 request、管理用途、原頁綁定摘要、OIDC 會話摘要、到期值及 nonce 納入挑戰。可信端以原 Master Password 解包 SP06-07 同格式的操作私鑰並簽章。在挑戰發出後第 59 秒受理。插件確認階段無管理憑證交付。後端在原頁領取時再查原身分、MFA、設備狀態及與原頁的綁定，1 次簽發、1 次清單交付；原頁看到 2 台設備，唯一的「目前設備」公鑰對回首機。以另一頁領取、重送相同簽章、重領原 request、只帶 cookie 讀清單均回 HTTP 403，成功計數不變。

**證據。** `positive.challengePublic`、`pageDigest`、`oidcSessionDigest`、`challengeExpires` 及 `nonceSha256` 可對回 `issuedAt59` 與 `deviceList`。起始計數 `{sessions:0,listResponses:0}`，結束 `{sessions:1,listResponses:1}`。[正式輪 JSON](./acceptance.json) · [後端綁定與判定](../../../core/infra/local/management-login/service.py)

## AC02　拒絕、單次使用與第 60 秒截止｜通過

> 逐案測錯密碼、未綁定或已撤銷設備、缺少必要 MFA、使用一般 Vault 權杖、他部署或其他用途的確認，以及重用或過期的挑戰。各案新增管理會話及交付的設備資料均為 0。以受控時鐘核對登入挑戰在第 60 秒失效，附各案判定與伺服器計數。

| 案例 | 實測結果 | JSON `denials` 內的紀錄 |
| --- | --- | --- |
| 錯誤 Master Password、缺少 MFA、缺少設備證明與會話 | 錯密碼在可信端無法解包簽章金鑰；原頁直接領取回 403。缺 MFA 的登入、缺身分及設備證明的挑戰也各回 403 | `wrong-password-no-proof`、`missing-identity-mfa`、`missing-session-and-proof` |
| 已授權但未綁管理金鑰、已撤銷、一般 Vault 權杖、舊 Portal 登入 | 各回 403。未綁定者已取得真正的日常設備會話，仍無管理權 | `authorized-unbound-device`、`revoked-device`、`daily-token-only`、`legacy-portal-login-only` |
| 他部署、其他用途、同一設備不同登入會話、簽署後 MFA 已失效 | 另一實際部署的有效簽章、同一操作金鑰對其他用途的簽章、切換原 OIDC 會話都回 403。在正確簽署後以測試控制使該 OIDC 會話的 MFA 失效，原頁領取亦回 403 | `foreign-deployment`、`other-purpose`、`different-oidc-session`、`mfa-expired-after-confirm-before-claim` |
| 重放確認、重複領取、錯頁、只帶管理 cookie | 四案均回 403 | `challenge-replay-before-claim`、`repeated-claim`、`other-page-claim`、`cookie-without-origin-bound-tab` |
| 挑戰到期 | 另一筆有效挑戰先正確簽署，推進管理時鐘至發出後第 60 秒再提交，回 403 | `challenge-at-60`、`challengeBoundary` |

**證據。** 表中 16 個拒絕案例各自取伺服器計數。每案 `before == after`，新增管理會話 **0**、成功清單回應 **0**、回覆所含設備 **0**。第 59 秒的正向對照使用不同的一次性挑戰。[逐案前後計數及回覆](./acceptance.json) · [驗收情境](../../../core/infra/local/management-login/acceptance/run.py)

## AC03　登出、撤銷、15 分鐘到期與秘密留存｜通過

> 分三輪取得管理會話，分別登出、撤銷設備或推進至簽發後滿 15 分鐘。各輪的下一次受保護查詢均拒絕，仍獲授權的設備須重新登入。核對後端持有的公鑰與公開綁定。請求、資料庫及日誌中的合成主密碼、Vault 解密金鑰及操作私鑰標記命中 0，日誌中的完整會話憑證命中 0。

| 檢查 | 實測結果與證據 |
| --- | --- |
| 登出 | 用已登出的原會話重查清單回 403；仍有效的首機重新完成確認取得新的 request 與管理會話。`logout` |
| 到期 | 於簽發後第 899 秒讀取回 200，第 900 秒用同一會話讀取回 403。重新登入產生不同 request。四次成功簽發的 `expires − issued` 均為 900 秒。`positive.issuedAt59`、`expiry`、`logout.fresh` |
| 撤銷 | 經已驗管理會話及原有設備簽署操作撤銷合成首機。撤銷目標與 AC01 的首機公鑰相同。下一次原會話讀取回 403，已撤銷的日常會話再要求管理挑戰亦回 403。`revocation` 及 `denials.revoked-device` |
| 安裝信任 | 兩個部署均只向管理綁定提供公鑰與設備簽章。比較安裝綁定摘要、來源、Vault 及首機指紋；後端認定的是部署時由既有 Owner 綁定的操作公鑰。私鑰留在可信端的密碼包裝內。`scan.bindings` |
| 應用層請求、服務端資料、日誌 | 從可信 CLI 採集 69 筆請求的路徑、標頭、cookie、內容共 46,063 bytes。抽讀兩部署的來源與設備目錄共 4 個資料庫檔案、344,064 bytes；另取兩個專案的 backend／gateway／receiver 應用日誌共 380 bytes。對兩套合成密碼、Vault 金鑰及操作私鑰原始值／編碼的 26 個標記皆命中 0。日誌對完整會話憑證及原頁機密的 29 個觀測值亦命中 0。`scan.requests/database/logs/logSessionCredentials` |

上述查驗範圍是本機這兩套部署的指定資料庫、應用請求及應用日誌。管理頁與真實 Chrome 插件間的切換、Mac 端安裝與 Owner 人工見證另行驗收。[原始回執、掃描與清理結果](./acceptance.json)

## 複核與重跑

另一位自動化驗收者使用相同固定來源，在新的 `kg-sp0701-67e581a459f7` 與 `kg-sp0701-40e7f09ab371` 部署重跑。兩輪各觀測 4 次簽發、2 次獲准清單交付、16 個拒絕案例，以及第 59／60 秒和第 899／900 秒的相同邊界。兩份證據的秘密標記命中均為 0，四個專案皆完成清理。[獨立輪原始證據](./independent.json)

第一行可離線核對兩輪的程式摘要、作用域、四次簽發及 16 案前後計數。第二行在已備妥 SP06 固定映像的本機 Rancher 建立兩個新的合成專案，透過實際 HTTPS／MFA／設備簽章重跑。輸出檔名須尚未存在。[離線複核程式](./review.py) · [本輪使用的驗收程式](../../../core/infra/local/management-login/acceptance/run.py)

```powershell
python -B docs/reports/sp07-01/review.py docs/reports/sp07-01/acceptance.json docs/reports/sp07-01/independent.json
python -Bu core/infra/local/management-login/acceptance/run.py .trial/sp07-01-repeat.json
```

需求 F05、F08–F10、F20，安全要求 S01、S02、S04，證據 E01／E03／E06。可沿用到 macOS 一鍵安裝包的交付包括管理登入與綁定協議、後端組合介面、拒絕向量及離線複核。原始碼與回執固定的是本輪本機配置。

SP07-INT 分開了管理時鐘與配對程序的狀態。上列兩份歷史回執依原報告記錄的逐檔摘要核對[單卡驗收時的原始碼](./accepted-source.zip)；新產生的回執仍核對目前工作目錄的原始碼。[整合結果與管理時限回歸](../sp07-int/README.md)
