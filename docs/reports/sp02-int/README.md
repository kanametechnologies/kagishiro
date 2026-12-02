# SP02-INT 驗收報告｜串接瀏覽器、本地入口、設備驗證端與通知

**5 SP · AC01、AC02、AC03 本地通過 · Owner 待審。**

**Story 內容**　作為獨立驗收者，我要用 01 的格式與持有人表、02 的兩瀏覽器、03 的發碼前驗證、04 的通知收集器、05 的入口配置、06 的設備驗證端及 07 已實測的本地 IaC stack 重跑，核對跨元件的成功與拒絕。兩輪都由 Chrome 在乾淨的擴充套件內新產密文，在本地 stack 登錄 Firefox 實際產生的公鑰，再以 Firefox 讀回。恢復驗證另使用兩個 Go 程序，分別保管客戶端與驗證端的測試材料。[Story Card](../../sprint-02-stories.md#sp02-int串接瀏覽器本地入口設備驗證端與通知) · [三條 AC 比對結果](comparison.json)

## AC01　跨元件完成讀取及雙通道續辦

> **成功輪。** 從 07 固定版本的本地 IaC 重建隔離配置。甲瀏覽器產生指定可攜密文，乙瀏覽器以同一 Owner 已授權的測試設備經核准入口讀回，在本地解鎖並核對版本及附件摘要。另起乾淨新設備走同一部署的恢復入口，完成 03 的本次主密碼及新設備持有證明，由 04 消耗該許可。SMS 與 Email 收集器各增 1，同次雙通道完成才可續辦，該新設備此時仍無 Vault 讀權。

| 通過條件 | 實測 |
| --- | --- |
| Firefox 讀到 Chrome 本輪產生的同一份密文，交付指定項目及附件 | `positive-read` 經 DPoP 簽署、入口核對及已簽署的後端交接，後端交付 1、Firefox 密文收件 1、明文收件 1。P3 版本 2、附件 att-01 長 12 bytes，附件 SHA-256 為 `997e1c3bb93a897334b882b4883a65c4a95cfd2b9666a08d35cb70615d6aaaea`。逐項比對獨立答案。 |
| 同一主密碼／新設備證明才能發送及續辦 | `successful-recovery` 經同一入口將本次 OPAQUE 請求送到獨立驗證端，核對新設備簽章。兩個收件器與一次性許可各增 1。只有 SMS 確認時續辦回 403，Email 亦確認後續辦成功 1 次。 |
| 新設備仍無 Vault 讀權 | 恢復流程保留原有一台已登錄的設備。新恢復客戶端沒有 Vault 權杖，以一般讀取入口實測回 403 `missing-access-token`，後端交付 0。 |

**AC01 通過。** JSON 的 `sourceSha256LF` 按七張卡列出輸入及本次連接程式。以 `reads[].op` 查瀏覽器、TLS、入口及後端，以 `flows[].op` 查發碼、同一交易的兩次確認及續辦；`sameRequest` 為交易識別。同一流程的擴充套件、Go 簽發或持有者，以及各收件端只保留公開識別或計數。[正式輪](run-01.json) · [獨立重跑](reviewer-01.json)

## AC02　逐項移除條件再恢復

> **拒絕輪。** 從相同乾淨基線分別只改錯主密碼、網路准入、已授權讀取設備的證明，另以錯 Vault 向量驗本地拒絕。錯密碼時簡訊與 Email 各增 0；入口拒絕時記最早拒絕點、業務與通知皆增 0；缺有效設備時零受保護密文；錯 Vault 時零明文。各輪版本與設備登錄不變，恢復合法輸入後再呈現成功對照。

| 每次變更 | 最早拒絕點與收件 | 合法輸入恢復對照 |
| --- | --- | --- |
| 輸入其他主密碼 | OPAQUE 客戶端無法完成 KE3，得到 `client-authentication-failed`。許可、SMS、Email、續辦增量皆為 0。 | `password-restored` 四個計數各增 1。 |
| 關閉本地網路准入 | `network-denied-read` 及 `network-denied-recovery` 均由 Gateway 回 403 `network-admission`。後端無交付，恢復驗證端沒有收到該請求，通知增量為 0。 | `network-restored-read` 交付 P3；`network-restored-recovery` 兩收件器各增 1。 |
| 同一設備與有效會話缺少本次 DPoP | Gateway 回 403 `missing-device-proof`，後端交付與瀏覽器密文收件均為 0。 | `device-restored` 有全新證明，交付並讀回 P3。 |
| 可信客戶端用錯 Vault 上下文 | 受保護讀取通過，密文收件 1。Firefox 在本地拒絕 `vault-context`，明文收件 0，本地收件計數與版本不變。 | `vault-restored` 使用原 Vault，明文收件 1。 |

**AC02 通過。** 每輪固定 1 台已授權設備、資料版本 2。兩個部署各跑 7 個讀取案例和 5 個恢復案例。每筆讀取的通知計數前後相同，成功恢復與兩次正向對照合計各有 3 次雙通道發送及續辦。[逐案收件與版本](run-01.json) · [另一次實測](reviewer-01.json)

## AC03　獨立重建與候選比較

> 另一位驗收者從空白本地 stack 按固定輸入重跑上述正負輪，核對新產生的逐跳觀測、收件與資料摘要。比較 A／B 的持有人與互通成本、入口與設備驗證位置，把 E01／E02／E03 對回各條 AC。將 05 的雲端估價及各受管服務待驗項目分欄列出。若只個別重播單卡結果，整合保留未完成。

**AC03 通過。** 2026-12-01 新加坡時間，正式輪由本地入口實作者於 23:33–23:34 執行，另一位瀏覽器驗收者於 23:35 從全新 stack 與設定檔重跑。兩輪 Windows 11、Chrome 158.0.8127.89、Firefox 160.0、Node 22.6.0、Go 1.26.5。27 份輸入雜湊與瀏覽器套件一致；兩輪各自新建的設備公鑰、TLS 葉憑證及 Chrome 密文雜湊不同。E01 對應 AC01 與 AC02 的密文、記錄及附件收件，E02 對應各輪的配置、路由、准入與後端交接，E03 對應簽發、設備、雙通道以及已登錄設備數。AC03 對每份原始 JSON 計算 SHA-256，再核對兩輪實際值及 SP02-07 配置。[交叉比對](comparison.json) · [獨立答案](../../../test-fixtures/vault-history/review/answers.json)

| 候選 | 持有人、互通或驗證位置 | 本輪適用範圍 |
| --- | --- | --- |
| D01-A · Owner 共用日常包裝 | 已授權設備同持 Owner 材料。一次包裝可供兩台讀取；新增設備須安全交付共用材料，輪替影響所有持有人。 | 本次以 Chrome 新產 A-L，由 Firefox 經已授權入口讀回。 |
| D01-B · 逐設備日常包裝 | 每設備各有自己的材料及包裝槽；新增一台要額外產生對應槽，可單獨輪替。SP02-02 由甲、乙各刷新自己的槽才完成雙向互讀。 | B 的瀏覽器互通已有 SP02-02 的實測；本次端到端路徑採 A。 |
| D04-A · DPoP | 設備在擴充套件內產生不可匯出的簽章鍵。token 端點驗公鑰綁定，每筆讀取驗方法、URI、權杖關聯；後端獨立查驗入口簽章、會話及物件權。 | Firefox 的 token 與讀取請求經本機傳輸橋轉送，橋固定擴充來源和本輪 CA，驗 TLS 主機名稱及憑證。 |
| D04-B · 逐設備 mTLS | 驗證點是實際終止 TLS 的入口，需為每台設備配置客戶端憑證，並將該連線的設備身分可信交接至後端。 | SP02-07 在本地同一 REST/WAF 配置已驗正負例；瀏覽器憑證配置及 Edge 模式另外待驗。 |

[D01 持有人清冊](../sp02-01/holders.md) · [Chrome／Firefox A、B 互讀](../sp02-02/README.md) · [入口交接矩陣](../sp02-07/README.md)

| SP02-05 雲端候選 | 固定假設估價（USD） | 受管服務與其他待驗項目 |
| --- | ---: | --- |
| 區域 REST Gateway＋WAF | 0.091785 | 實際 WAF/IP 規則、stage、TLS 與 IAM 呼叫權、帳單。 |
| 區域 HTTP API | 0.039656 | 區域入口限制、授權器及受管設備交接、帳單。 |
| CloudFront＋WAF＋HTTP API | 0.126513 | Edge／來源的准入與原始路徑、憑證終止、跨區祕密與日誌、帳單。 |

估價沿用 05 固定配置的 2 小時、10,000 筆請求；本次實測費用僅涉及 Owner 本機資源。真實電信／Email 投遞、實際雲端控制面、瀏覽器對正式憑證鏈的直接連線與對外可用性皆待各自輪次。主密碼及 OTP 使用本地合成輸入，測試用身分簽發與管理權限由驗收者控制。[SP02-05 估價與假設](../sp02-05/README.md)

## 從空白環境重跑

在已安裝 Chrome、Firefox、Python、Node 及已快取 Go 1.26.5 與 proof-lab 依賴的主機，從儲存庫根目錄執行。每人指定新的 JSON 檔名。執行器離線編譯恢復程序、建立新的堆疊、測試資料及瀏覽器設定檔，並在結束時清理。聚合比對器會拒絕相同設備、公鑰／憑證或新密文相同的兩份觀測。[本地執行器](../../../tools/sprint-02-integration/run.mjs) · [恢復入口適配](../../../tools/sprint-02-integration/baseline.py) · [比對器](verify_comparison.py)

```powershell
node tools/sprint-02-integration/run.mjs docs/reports/sp02-int/new-formal.json
node tools/sprint-02-integration/run.mjs docs/reports/sp02-int/new-reviewer.json
python -B docs/reports/sp02-int/verify_comparison.py docs/reports/sp02-int/new-formal.json docs/reports/sp02-int/new-reviewer.json docs/reports/sp02-int/new-comparison.json
```
