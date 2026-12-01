# SP02-05 驗收報告｜產出可重建的 AWS 隔離入口配置

**本地 AC01、AC02 均通過，交 Owner 審閱。** 在同一組參數下，三案的資源計畫皆可逐位元組重建。三份各移除一項保護的樣本均被拒絕。這一輪沒有登入 AWS、建立資源或發送測試請求。Owner 其後指定 07 與 INT 改用本地 IaC stack，以下 AWS 隔離與費用證據留待另行安排。[最新 Sprint 範圍](../../sprint-02-stories.md)

**這張 Story 做什麼（3 SP）**　單一 Owner 在花錢或開放入口前，先比較區域 REST＋WAF、區域 HTTP、CloudFront＋WAF＋區域 HTTP 三條路徑。交付物是同版模板、去敏參數、分區資源圖、正負樣本的逐項判定，以及可重算的成本與停止條件。涵蓋 D08-01～04、06，F01～F03、F25、F26、S01、S06 與 B3～B5。E02 收本地配置和估價；入口、後端及客戶端的實際准駁日後收 E03。[Story 原文](../../sprint-02-stories.md#sp02-05產出可重建的-aws-隔離入口配置) · [D08 清單](../../d08-stage2-ingress-admission-test-checklist.md) · [D10 費用口徑](../../d10-stage1-evidence-record.md)

## AC01　可重建、合法基線與必要保護

> 三種配置各由相同版本模板和參數重建資源計畫。列出網域、stage、預設路徑、授權器、TLS 終止、後端呼叫權、診斷與資料服務暴露、快取及准入檢查。合法基線通過本地檢查；移除一項必要保護的配置被標為不可啟用，具體列出差異。

**實測通過。** 2026-12-01 00:58 新加坡時間，Windows 11 build 26100、Python 3.12.10。兩次以新程序、兩個空目錄執行，輸出與落盤證據完全相同。每份模板均以 `sp02-05.ingress/1` 與同一參數檔渲染。檢查器在記憶體複製每案基線，刪掉下表的單一屬性或關聯，並確認只有指定檢查失敗。資源數含受條件控制的宣告。[資源計畫](plans.json) · [逐項檢查、移除位置及原值](results.json) · [兩輪執行紀錄與 SHA-256](local-run.json)

| 配置與核准路徑 | 正樣本 | 負樣本的唯一變更 | 觀察及判定 |
| --- | --- | --- | --- |
| 區域 REST＋WAF。Owner → 新加坡自訂網域 → 已綁 WAF 的 `lab` stage → 授權器 → 讀取函式 | 14 個資源，17/17 通過 | 刪除 `StageAcl` 的區域 WAF/stage 關聯 | `regional-acl-associated` 失敗，不可啟用 |
| 區域 HTTP。Owner → 新加坡自訂網域 → `lab` stage → 授權器 → 讀取函式 | 10 個資源，14/14 通過 | 刪除 `Read.Properties.AuthorizerId`，保留 `CUSTOM` | `single-protected-read` 失敗，不可啟用 |
| Edge。Owner → CloudFront＋全球 WAF → 新加坡區域 HTTP 來源 → 授權器 → 讀取函式 | 新加坡 10 個、us-east-1 管理 3 個，20/20 通過 | 刪除分發預設行為的 `CachePolicyId` | `edge-no-cache` 失敗，不可啟用 |

審閱另發現舊檢查可放行未綁 ACM 憑證的 Edge 配置，以及擴大為 /24 的 Owner 測試網段。保留原始觀測後，已獨立檢查完整的憑證綁定、SNI、TLS 最低版本與單一 IPv4 /32。複驗時分別移除 Edge 憑證、移除 SNI、把三案的 /32 改為 /24，五個負樣本全部被拒絕。[修正前紀錄](superseded-run.json) · [修正後五項結果](results.json)

| 要核對的控制 | REST＋WAF | 區域 HTTP | Edge＋區域 HTTP |
| --- | --- | --- | --- |
| 網域、TLS 與路徑 | `vault.sp02.example.invalid`；區域 ACM 憑證、TLS 1.2；根映射至 `lab`，只宣告 `GET /item` | 同左。無 `$default` stage 或 catch-all route | 同一 viewer 網域使用 us-east-1 ACM 憑證；兩段 HTTPS，viewer 最低 TLS 1.2，來源使用獨立網域 `origin.sp02.example.invalid` 與新加坡憑證。只把 GET/HEAD 交回來源，來源只宣告 GET |
| 入口與頻率 | 停用 execute-api 預設端點。區域 Web ACL 對測試 /32 外的來源執行 Block | 同樣停用預設端點。HTTP API 無直掛 WAF 功能。授權器需依 Gateway 提供的來源位址執行 /32 核對，此為外部函式驗收條件 | 來源停用 execute-api 預設端點。全球 WAF 同時核對 viewer Host 及測試 /32；預設分發域名不符合 Host 條件。來源仍須核對分發專用祕密 |
| B3／B4 驗證與 B5 呼叫權 | REQUEST 授權器 TTL 0；Gateway 呼叫權綁本帳戶、API 及授權器 ID；業務權限限該 API 的 `lab/GET/item` 和具名函式別名 | 同左，以 v2 REQUEST 授權器產生授權判定 | 同左。CloudFront 把 viewer Authorization、設備證明轉交，轉送時改用來源 Host。授權器須從已核准 viewer 網域及路由重建 DPoP 的外部 URI；若採逐設備 mTLS，需另證明 viewer 真正驗證及受信交接 |
| 快取、日誌、其他公開面 | stage 快取、追蹤及資料追蹤關閉，授權判定 TTL 0 | 無 Gateway 的回應快取，授權判定 TTL 0 | 受保護路徑套用管理政策 CachingDisabled，無其他快取行為或自訂錯誤回應；來源與授權判定同區域 HTTP |
| 共用表面與停用狀態 | 三案各只建立具名路徑，無 Portal、註冊、通知、公開診斷、函式 URL、資料庫或附件路由。Gateway 存 request ID 與狀態，保留一天；後端回應另需 `Cache-Control: no-store`。 | 預設 `SyntheticReadGate=closed`，模板不授予 Gateway 呼叫授權器或業務函式的權限，且沒有 DNS 建檔。三案速率 5/s、burst 10。 | 同左，且分發預設停用。範圍內所有業務與註冊應保持拒絕；管理與事故告警走獨立渠道。實際整個帳戶是否有其他政策或入口，須經讀回確認。 |

上述 `eligible-for-review` 代表可送 Owner 檢查。模板的業務閘預設關閉；Owner 核准及確認實際隔離後才可在指定測試窗口開啟合成讀取。未獲核准時三案的有效啟用狀態均為待驗。AWS 的 REST/HTTP WAF 差異、快取與轉送行為可由官方規格核對。[HTTP 與 REST 功能比較](https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-vs-rest.html) · [WAF 保護的資源及區域](https://docs.aws.amazon.com/waf/latest/developerguide/how-aws-waf-works-resources.html) · [CloudFront 快取政策](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-cache-policies.html) · [來源請求政策](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-origin-request-policies.html)

### 啟用前仍需的證據

| 核對處 | 未來執行 AWS 驗證時應留存的證據 |
| --- | --- |
| B3 入口、診斷及資料隔離 | 讀回帳戶、區域、簽章變更集、DNS、stage、預設端點、TLS 鏈及到期日、WAF 綁定與 Block 計數。核對專用測試網段與 IPv4/IPv6 實際路徑。盤點額外 Lambda 授權、Function URL、網域映射、資料／附件 IAM 與診斷面；同一合成身分對照允許讀取與隔離結果，核對業務執行、資料及通知計數。 |
| B4／B5 授權及私有資料 | 兩個 Lambda 別名是外部先決條件，另驗簽發者、Owner／MFA、當前設備、撤銷、物件權限與後端再核對。本次無身分函式或資料服務部署，不能由模板判定四關效果。實測須限制請求大小、別名或其專用函式的並行與角色，對同步授權器計費拒絕分帳；測試讀取固定合成物件。 |
| Edge 來源驗證 | `X-Origin-Verify` 列入 IdentitySource 只會要求有值。分發配置在 us-east-1 解析受限 Secrets Manager 名稱，新加坡授權器以專用讀取角色取得同版複本並做固定時間比對，缺值、錯值及失效版本皆應拒絕；一般客戶端、輸出與日誌不得取得真值。核實兩區版本同步、分發更新傳播、舊版截止與回滾拒絕。讀取分發配置的權限也需受限。未取得此證據前不能確認來源只接受指定分發。[AWS 的來源驗證範例](https://aws.amazon.com/blogs/networking-and-content-delivery/restricting-access-http-api-gateway-lambda-authorizer/) |
| 雲端啟閉 | 讀回獨立管理身分、告警送達、後端 `no-store`、實際 WAF／匿名與授權讀取行為、停用後最後封閉時間及副作用；重開前須再核對合成備份可驗真。此輪僅執行自有靜態規則，CloudFormation 服務接受變更集與實際建成仍待取證。 |

## AC02　同窗口成本、停止條件與清理

> 以相同請求數、測試時間與區域列出每個配置的 WAF／Edge／Gateway／授權器／日誌等資源與預估費用、停止條件、隔離方式、清理後仍可能計費的資源。Owner 能據此確認範圍、預算上限與執行窗口；缺確認時 07 的 AWS 實測維持未執行。

**本地計算通過。** 三案使用同一新加坡來源與 viewer、每案 2 小時各 10,000 次合法合成讀取，12 月 744 小時、每筆輸入 1 KiB、輸出 4 KiB。D10 共用新加坡主區；本輪固定小型讀取，沒有執行 D10 的東京／法蘭克福旅行或附件量測。每筆授權器 128 MiB × 50 ms、讀取函式 256 MiB × 100 ms，均以 x86 按需模型計，兩次呼叫各一筆。每筆 Gateway 與兩函式合計分攤 2 KiB 日誌，其中 Gateway 1 KiB，函式合計 1 KiB；保留一天，不假設壓縮節省。固定成本按存在 2 小時計。USD、1 計價 GB 以 2³⁰ bytes 換算，免付額、折扣、稅另計。單價查閱日為 2026-12-01（新加坡），每筆 SKU、單位及版本化官方價目 URL 都可查閱。[計算輸入](../../../core/infra/aws/ingress-lab/parameters.json) · [固定單價與官方費率來源](../../../core/infra/aws/ingress-lab/rates.json) · [逐項計算原始輸出](results.json)

| 每案每窗口預估 USD | REST＋WAF | 區域 HTTP | Edge＋區域 HTTP |
| --- | ---: | ---: | ---: |
| Gateway | 0.042500 | 0.012500 | 0.012500 |
| WAF（一 ACL、一條規則、10,000 次檢查） | 0.022129 | 0 | 0.022129 |
| 授權 Lambda ／ 讀取 Lambda | 0.003042 / 0.006167 | 0.003042 / 0.006167 | 0.003042 / 0.006167 |
| 日誌寫入 ／ 保留 | 0.013351 / 0.000018 | 0.013351 / 0.000018 | 0.013351 / 0.000018 |
| 傳給 viewer（區域服務或 Edge 出站） | 0.004578 | 0.004578 | 0.004578 |
| Edge HTTPS ／ 請求傳回來源 | 0 | 0 | 0.012000 / 0.000572 |
| 來源祕密與讀取 | 0 | 0 | 0.052156 |
| **同口徑合計** | **0.091785** | **0.039656** | **0.126513** |

例如 REST 的 WAF 為 (5＋1) × 2/744 ＋ 10,000 × 0.0000006。Edge 把 AWS 來源至 CloudFront 的回應傳輸按零增量估算，viewer 出站另計；分發所在區讀一次祕密、區域授權器保守估每請求讀一次，兩區各一份祕密按時分攤。三案合計約 USD 0.257953。假設使用既有 DNS 區、標準不可匯出 ACM 憑證、固定合成資料、基本服務監控；排除付費 DNS 查詢／新區、額外 WAF／Edge 日誌、額外告警與查詢、真實 IdP／簡訊／信件、Secret 輪替與複寫額外作業及重試。若後續 AWS 驗證需啟用任何排除項，應加入用量和當日單價重算後再確認窗口。[API Gateway 定價](https://aws.amazon.com/api-gateway/pricing/) · [CloudFront 定價](https://aws.amazon.com/cloudfront/pricing/) · [WAF 定價](https://aws.amazon.com/waf/pricing/) · [Secrets Manager 定價](https://aws.amazon.com/secrets-manager/pricing/)

| Owner 可審閱的執行決定 | 明確條件 |
| --- | --- |
| 帳戶、區域、範圍 | 只限一個隔離 Owner 測試帳戶，別名 `isolated-owner-lab`，新加坡服務區，Edge 多一個 us-east-1 管理區。每次只開一案，以 `/32` 專用來源、登記設備和合成資料讀取；正式資料、正式網域及通知資格均不可帶入。 |
| 窗口、上限 | **提議**每案最長 2 小時、最多 10,000 筆、USD 1.00／案，三案活動上限 USD 3.00。Owner 尚未填核准金額、實際 UTC 起訖、帳戶與可用獨立管理人憑證。參數中的批准欄位為 null，本輪 AWS 狀態為「未執行」。 |
| 停止與封鎖 | 達時間或筆數先到者立即停止送測；成本估計達核准上限的 80% 通知 Owner，達 100%、計數脫節、告警失聯、錯誤身分可取得資料、配額失控或無法確認隔離即關閉業務。從獨立管理路徑把兩個 Lambda 呼叫許可收回、閘恢復 closed；Edge 同時停用分發，停發通知／停入口映射，驗最後封閉時刻與零新增業務。預算告警有延遲，限流也允許短暫突發；帳單仍可能超額。 |
| 清理與可能續費 | 先保存去敏輸出與用量、撤回測試授權，再刪除專用映射／stage／API／Lambda 權限，解除 WAF 關聯；等分發停用傳播後刪除分發、Web ACL、IPSet。處理專用日誌與留存期、兩區祕密（先複本後主本）、測試 DNS、監控告警及角色。不得刪共用憑證、DNS 區、證據或備份。未清 ACL／規則、DNS 區、日誌／查詢、祕密複本、額外告警與殘留流量可續費；分區查殘留清單，待帳務資料齊全後比對用量與實際 USD。 |

### 本地重跑

本輪由負責 SP02-05 的 Codex sub-agent 執行，主驗收者 Codex 另行重建並比對資源計畫與結果檔，逐項核算費用加總，並重測缺少憑證、缺少 SNI 及三個放寬測試網段案例。五個案例均被擋下。

在儲存庫根目錄，以 Python 3.12 執行下列指令。第一行重新產生並比對已交付的兩份 JSON；第二行可改用任意尚未存在的輸出目錄來保留整份新結果。腳本只使用標準函式庫及本地固定費率。所有模板、參數及腳本的 SHA-256 在 results.json 內。[產生與檢查程式](../../../core/infra/aws/ingress-lab/plan.py) · [資源模板](../../../core/infra/aws/ingress-lab/templates.py)

```powershell
python -B core/infra/aws/ingress-lab/plan.py --verify docs/reports/sp02-05
python -B core/infra/aws/ingress-lab/plan.py --output .sp02-05-review
```
