# Sprint 04 看板｜第一個交付：Rancher Desktop 本地 Vault 試用版

**Owner 於 2026-12-03 接受四張 Story 及其 AC。** SP04-01、02、03 共 9 SP，九條 AC 已通過本地實測與獨立重跑，Owner 已於 2026-12-05 接受三份交付報告。SP04-INT1 共 5 SP，Owner 已於 2026-12-05 接受整合報告，AC01 獨立人工見證待驗。Owner 可在本機試用版保存、修改帳密，並於容器重建後讀回原項目。[逐條整合報告與試用包](./reports/sp04-int1/README.md)

上游固定於已結案的 Sprint 03，提交為 `c1e24d6`。[GitHub 結案版本](https://github.com/kanametechnologies/kagishiro/commit/c1e24d65b9c45944f439cf0fab64d87bea66040d) · [Sprint 03 整合證據](./reports/sp03-int/README.md)

| 順序 | Story 與交付物 | SP | 可獨立驗收的方式 |
| --- | --- | ---: | --- |
| 並行 A | [SP04-01　在 Rancher Desktop 啟動可持久保存的後端](./stories/sprint-04/sp04-01.md) | 3 | 從空白專案啟動，核對入口與首機，使用 SP03 的密文樣本驗重建後的持久性。 |
| 並行 B | [SP04-02　經核准入口保存、更新與拉取有版本的密文](./stories/sprint-04/sp04-02.md) | 3 | 用已授權的測試客戶端與隔離資料庫驗證寫入、拒絕、重送和版本衝突。 |
| 並行 C | [SP04-03　在可信擴充頁手動解鎖與編輯登入項目](./stories/sprint-04/sp04-03.md) | 3 | Chrome、Firefox 各用一個乾淨設定檔與同契約測試端，驗手動新增、修改、上鎖與重開。 |
| A、B、C 後 | [SP04-INT1　由另一位驗收者整合三卡並交付試用包](./stories/sprint-04/sp04-int1.md) | 5 | 依同一份指引，使用實際容器與擴充套件完成兩輪手動操作，核對後端實收與獨立預期值。 |
| **第一個交付合計** | **3 張功能卡、1 張 integration story、12 條 AC** | **14** | **由 Owner 逐條審閱報告後接受或要求重做。** |

## 三份單卡報告

| Story | 逐條實測 | 獨立驗收證據 |
| --- | --- | --- |
| [SP04-01 本機部署報告](./reports/sp04-01/README.md) | 從空卷註冊一台設備，只有回環入口開放。停止入口零收件，重建兩個容器後以原設備重登入，讀回同一份密文。 | [全新 Rancher 專案的重跑紀錄](./reports/sp04-01/reviewer-01.json) |
| [SP04-02 密文 API 報告](./reports/sp04-02/README.md) | 每輪 18 筆 HTTPS 操作。提交後斷線重送取得原回執，同前版的並行寫入只有一筆成功，失效會話與未授權設備的讀寫均遭拒絕。 | [全新設備與資料庫的重跑紀錄](./reports/sp04-02/reviewer-01.json) |
| [SP04-03 瀏覽器介面報告](./reports/sp04-03/README.md) | Chrome、Firefox 各自操作可信擴充頁，從契約測試端讀回修改值。關閉整個瀏覽器再重開須重新解鎖，版本衝突與回覆遺失有不同畫面狀態。 | [全新瀏覽器設定檔的重跑紀錄](./reports/sp04-03/reviewer-01.json) |

## 三條工作線共用的契約

- **部署與身分。** 首個測試配置採單一 Owner、Windows Rancher Desktop、可執行 Docker Compose 的容器引擎、Chrome 與 Firefox。僅開放本機 HTTPS 入口，保留原設備、部署身分及資料卷。本地測試 IdP 與 MFA 供登入和首機註冊。Master Password 只輸入獨立安裝的可信擴充頁。
- **資料與操作。** 一筆登入項目含標題、網站、帳號及密碼。客戶端產生穩定的項目 ID，將欄位在本地加密。提交含操作 ID、預期前版與密文。第一次建立以「不存在」為前提，成功得 v1。依 v1 修改成功得 v2。相同操作重試取得原回執，過時前版回報衝突。拉取必須經已核准入口取得後端保存的版本與密文。
- **畫面承諾。** 只有取得耐久提交回執才顯示「主庫已保存」。畫面分開呈現備份狀態。沒有獨立備份完成證據時顯示「備份未確認」或實際的「待備份」狀態。

單卡使用同一項目路徑 `/items/{id}`。PUT 傳入 `operationId`、`expectedVersion` 與 `ciphertext`，建立時前版為 `null`，更新時為正整數。密文封裝的序列化位元組使用標準 Base64 傳輸。`200` 提交回執包含 `id`、`version`、`operationId` 與 `ciphertextSha256`。GET 回傳同一 ID、版本、密文與摘要。版本衝突與操作 ID 重用但內容不同各自回傳可識別的 `409` 原因。SP04-02 以真實儲存服務驗收，SP04-03 以相同契約的本地測試端驗收。

## 驗收與後續

每份報告要寫明 Story 用途、逐條 AC 原文、預期與實測值、通過／失敗／待驗、版本、重跑步驟及證據位置。整合報告另列三個上游的版本、兩款瀏覽器各自的操作代號與獨立重跑結果。記錄只用合成資料，遮蔽密碼、權杖與私鑰。

首批 14 SP 涵蓋主庫的手動讀寫及重建。第二批 8 張單卡及 SP04-INT2 共 30 SP，已驗收本機異構備份、斷線補傳、逐版五秒還原與兩種可信歷史候選。Owner 於 2026-12-06 接受 [INT2 整合報告](./reports/sp04-int2/README.md)，Sprint 04 兩批共 13 張卡、44 SP 結案。備份服務 99.99% 需另取完整曆月證據。[第二批 Story、相依與 AC](./sprint-04-backup-restore-stories.md) · [原始試用流程](./local-rancher-vault-demo.md) · [完整 Sprint 路線圖](./mvp-agile-implementation-plan.md) · [D10 驗證計畫](./d10-backup-availability-dr-latency-cost-validation.md)
