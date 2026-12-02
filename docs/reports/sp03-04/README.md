# SP03-04 驗收報告｜瀏覽器註冊並讀回第一筆資料

**5 SP · AC01、AC02 本地通過 · Owner 已於 2026-12-03 接受。** 作為 Owner，我要在可信擴充套件處理 Master Password，透過已核准的本地入口完成註冊，並讀回新 Vault 的指定項目。[正式 Story Card](../../stories/sprint-03/sp03-04.md)

## AC01　兩款瀏覽器註冊與本地解鎖

> Chrome、Firefox 各用乾淨設定檔和獨立空白部署，走 Portal、可信客戶端、Owner 驗證及設備持有證明。註冊後以一般讀取路徑取得指定密文，本地解鎖後的合成項目 ID、版本及附件摘要與獨立答案相符。

**預期**　每款瀏覽器從四項持久計數全零開始。受信管理端確認部署、核對指定 Owner 與 MFA 後，只核准該擴充套件實際持有的設備公鑰。瀏覽器透過一般入口讀回剛儲存的密文，並以客戶端輸入的 Master Password 解鎖。

**實測通過。** Chrome 158.0.8127.89、Firefox 160.0 各使用獨立的新設定檔和 SQLite 部署。擴充套件自行產生不可匯出的 P-256 設備私鑰及新密文，對 Portal 挑戰簽名。管理端核准的公鑰指紋與持久首機紀錄一致。提交後 Owner／Vault／首機／授權消耗均為 1。一般讀取經核准入口驗 DPoP、後端驗受信交接、SQLite 驗該設備新的讀取簽章，兩款瀏覽器均讀回與提交時逐位元組相符的密文。

| 每輪的瀏覽器 | 讀回的登入項目 | 讀回的附件 | 獨立比對 |
| --- | --- | --- | --- |
| Chrome 158.0.8127.89 | P3，版本 2 | att-01，12 bytes | 記錄及附件 SHA-256 均符合答案 |
| Firefox 160.0 | P3，版本 2 | att-01，12 bytes | 記錄及附件 SHA-256 均符合答案 |

附件 SHA-256 為 `997e1c3bb93a897334b882b4883a65c4a95cfd2b9666a08d35cb70615d6aaaea`。可從 `browsers[].approved` 對回 `afterCommit.linked`，再比較 `observations[].receiver.item` 與獨立答案。正式輪與另一位驗收者的重跑各自新建兩個部署。[獨立答案](../../../test-fixtures/vault-history/review/answers.json) · [正式逐跳證據](run-01.json) · [獨立重跑](reviewer-01.json)

## AC02　鎖定與未授權設備

> 鎖定客戶端後再讀，明文收件數為零。另在入口交接前換成未授權設備，密文收件數為零。每輪記錄瀏覽器、入口與後端的觀測，核對 Portal 和服務端收到的欄位均無 Master Password、設備私鑰或明文 Vault Key。

**預期及實測**　以下結果在正式輪及獨立重跑的兩款瀏覽器都相同。收件數取自實際瀏覽器頁面，後端交付另依服務事件計數。

| 操作 | HTTP | 後端交付／瀏覽器密文收件 | 擴充套件結果 |
| --- | ---: | ---: | --- |
| 合法讀取並輸入正確 Master Password | 200 | 1／1 | 明文收件增加 1 |
| 保留 Owner 會話，入口收到另一設備簽署的 DPoP | 403 | 0／0 | 入口拒絕 `session-device-binding` |
| 鎖定後，以原設備發一般讀取 | 200 | 1／1 | 明文收件增加 0，鎖定前後收件計數一致 |
| 嘗試錯誤密碼，之後以正確密碼重新解鎖 | 200（恢復讀取） | 1／1 | 錯誤密碼維持鎖定，恢復後明文收件增加 1 |

**AC02 通過。** 每案保留頁面、Gateway、持久服務的觀測。Portal 接收登入證明、請求、公鑰及簽章。入口接收持有證明、授權及密文包裝；一般讀取後端接收簽章交接、一次性挑戰、權杖及設備證明。逐層比對收到的欄位名稱，以及擴充套件建立和解鎖密文的路徑，該組案例未觀測到 Master Password、設備私鑰或明文 Vault Key 交給 Portal 或服務端。可查 `audit.fields`、`audit.portalEvents`、`audit.deviceEvents` 與 `observations`。[正式紀錄](run-01.json) · [複驗紀錄](reviewer-01.json)

## 驗收環境與重跑

2026-12-01 在本機 Windows 11、Node 22.6.0 執行。E03／E04 對應 F02、F04–F06、F08–F11、S01–S03 及 B2–B5。部署使用 SP02-07 的本地 REST/WAF 配置、DPoP 和首機交易路由。擴充頁面經受限的本機測試橋送出請求，橋僅接受測試來源及已配置的回環目標，依本輪 CA 核對 HTTPS 主機。Owner 登入與 MFA 使用本地簽發端；管理核准表單由受信測試驅動器操作。正式 IdP、實際簡訊和 Email、雲端入口另待部署環境驗證。[上游入口證據](../sp02-07/reviewer-02.json) · [執行器](../../../tools/sprint-03-integration/run.mjs)

從 repo 根目錄執行下列命令，請指定新檔名。JSON 內含本輪配置、程式及擴充套件摘要。

```powershell
node tools/sprint-03-integration/run.mjs SP03-04 docs/reports/sp03-04/local-review.json docs/reports/sp02-07/reviewer-02.json
```
