# 本機 Owner 管理登入 API

在已完成首機註冊的 SP06 常駐 Rancher 部署上啟用本功能。部署、來源、Vault、Owner、首機公鑰及操作確認公鑰共同構成安裝綁定。管理端只持有公鑰。原 Master Password 與受其包裝的操作私鑰由可信端使用。

## 啟用與獨立操作

使用本機安裝資料夾、原 Owner 首機的加密設定檔、已配置的 SP06-07 操作金鑰。執行前確認本機目錄及指定的部署。CLI 會在可信終端提示原 Master Password。操作碼及 MFA 碼來自該部署的本機收件端。

```powershell
python -B core/infra/local/management-login/enable.py $installation $ownerProfile $wrappedPolicy
python -B core/infra/local/management-login/owner_client.py $installation $ownerProfile $wrappedPolicy
```

尚未綁定操作金鑰的既有安裝，可由原 Owner 在本機明確執行 `enable.py $installation $ownerProfile $newPrivatePolicyFile --create-policy`。安裝器比對已註冊首機的公鑰，用原設備對整份安裝綁定簽名，產生 `management-public.json`。只讀掛載的公開檔還須通過部署、已註冊首機及設備目錄中固定摘要的比對。指定同一路徑重啟時使用相同綁定。需要保存操作私鑰的既有目錄仍由可信端持有。額外管理設備、公鑰輪替及遺失首機的恢復另走設備管理流程。

此單卡的獨立啟用入口以 SP06-01 的常駐 backend 為基線。偵測到現有自訂 backend 會提示在同一入口組合。整合者可把 `service.ManagementMixin`、`service.ManagementHandlerMixin` 放在現有 Application／Handler 前方，以 `service.serve(CombinedApplication, CombinedHandler)` 啟動，保留既有設定、額外服務及掛載，再加入本元件與 `/management-public.json:ro`。日後重建仍需選用這個組合。此次沒有自動替換已裝其他 overlay 的 backend。

## 供管理頁與可信插件使用的介面

| 端點 | 呼叫者及必要條件 | 回應 |
| --- | --- | --- |
| POST `/management/start` | 管理頁在自己的來源產生 32 bytes 隨機值，以 Base64url 放進 `X-Kagishiro-Page`，只留頁面記憶體 | 公開 request 識別及專屬 Secure、HttpOnly、SameSite=Strict 的原頁 cookie |
| POST `/management/challenge` | 可信端提交 request、本機 Owner 的有效 DPoP access token 與當次設備證明。後端同時查核本機身分服務已驗 MFA 的會話、設備即時狀態及安裝綁定 | 包含管理用途、原頁與原 OIDC 會話摘要、唯一 nonce 與到期秒數的挑戰。從發出起 60 秒失效 |
| POST `/management/confirm` | 同一部署、設備、Owner 與原 OIDC 會話提交 request、本次 DPoP，以及以原 Master Password 在可信端解包後簽出的 proof | 單次確認成功回執。插件收不到管理憑證 |
| POST `/management/claim` | 原管理頁提交相同 request、原頁 cookie 及記憶體證明；後端重查原 OIDC 身分／MFA 與當前設備狀態 | 一次簽發管理 cookie，回傳簽發／到期秒數，最多 900 秒 |
| GET `/management/devices`、POST `/management/logout` | 原來源、管理 cookie 及原頁記憶體證明，讀取時查當前設備目錄 | 已核對部署與設備清單，或登出回執 |

管理頁的 POST 要求同一確切 Origin 及 JSON。cookie 的作用域無法區分同一回環位址上的多個埠，頁面隨機證明限本次原始來源使用。重新載入而丟失記憶體證明時需重新登入。登入前置請求最多等 60 秒啟動設備挑戰，挑戰另有完整 60 秒。管理會話自核發起計算，不因查詢而延長；重建 backend 會丟棄未消耗挑戰及管理會話。管理生命週期時鐘依單調時間前進。測試用的時鐘及計數器僅由單獨的 acceptance 入口提供。

既有 `/login`、`/prepare`、`/apply` 在啟用本管理組合後也先查管理 cookie 及原頁證明，再行原有設備簽章或 MFA 驗證。管理會話並非 Vault 的 DPoP 權杖，不能替代手動備份等其他用途的確認簽章。

[Story 卡](../../../../docs/stories/sprint-07/sp07-01.md) · [驗收報告及重跑入口](../../../../docs/reports/sp07-01/README.md)
