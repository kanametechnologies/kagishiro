# 本機 Vault 會話與撤銷

本機配置使用單一 Owner 的設備目錄、SP05-05 管理 Portal、SP05-03 的日常 MFA 政策及 SP04 密文項目儲存。SP05-07 使用已登錄的兩台邏輯設備，在逐次檔的有效日常會話中驗證線上授權。每次揭示密碼的本地確認另有 [SP05-04 驗收](../../../docs/reports/sp05-04/README.md)。

- `/identity/login` 使用部署的本機測試 IdP 核驗 Owner 與互動 MFA。身分聲明綁定目標部署及設備。設備用新 DPoP 證明交換 `/session/open`，服務在 SQLite 權威交易內確認目前登錄狀態，並將日常登入時刻綁定於會話。管理 Portal 有自己的登入會話。
- 每次合法刷新都在原會話期限內輪替 opaque refresh 憑據。服務只保留其摘要、設備與會話關係。兩個同時到達的請求由同一本機權威依序裁定。服務重啟後記憶體中的登入、刷新及會話結束，Owner 可再登入，耐久撤銷仍有效。
- 列出、讀取及寫入沿用設備綁定的 access 與 DPoP，在主庫交易內重新核對目前設備及原 Vault 登錄。讀取持有設備目錄的交易鎖直到後端送出該次資料。批准使用 SP05-02 的原核對資料與唯一決定記錄。讀取、提交、發出續期的觀測序號以及撤銷錨點都寫在同一設備目錄。SP05-08 另驗在途交付段。
- Owner 從原 Portal 撤銷後，事件及設備狀態在同一耐久交易提交。各線上路徑實際拒絕目標設備後登記確認。權威狀態不明時停止交付並保留原確認數。全域畫面的第五項為災時唯讀，本卡可獨立驗到四項。

## 從乾淨環境重跑

在具備 Rancher Desktop Moby、已快取的 SP04 本機映像、Chrome、Python、Node 與上游試用包相依套件的 Windows 主機，從儲存庫根目錄指定新的證據檔。控制器核對 Rancher 與映像摘要，建立全新回環 HTTPS 專案、合成項目及專屬瀏覽器設定檔，結束後移除該輪卷。提交後與線上四項確認後各保存一張 Portal 截圖。正式設定使用 `compose.yaml`。驗收另疊加 `acceptance.yaml`，供私有 Unix socket 預置兩設備、暫停查詢與截斷指定回覆。

```powershell
python -B tools/live-session/verify.py docs/reports/sp05-07/my-review.json
```

[會話服務](./session.py) · [可信頁會話](../../../clients/shared/live-session/session.js) · [驗收器](../../../tools/live-session/verify.py) · [逐條 AC 與去敏證據](../../../docs/reports/sp05-07/README.md)
