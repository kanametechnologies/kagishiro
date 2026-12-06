# 本機日常 MFA 政策

SP05-03 在 SP04 Rancher 試用版上加入設備檔位。瀏覽器沿用原 HTTPS Portal 登入、Master Password 本地解鎖、DPoP 及 item API。Portal 真的核對本機測試 Owner 與 MFA 後才記下登入，簽出應用會話時綁定設備指紋、檔位及該次 MFA 完成時間。每次取用項目時，SQLite 在讀取／寫入交易內重新向政策取決定。其他身份、設備及短效權杖檢查也必須通過。[實作](./service.py) · [政策](./policy.py)

| 檔位 | 登入及後續使用 |
| --- | --- |
| boot | 若能證實仍在同一次 OS 開機且原會話有效，可以沿用 MFA。本機擴充頁目前沒有受信 OS 證明來源。Owner 在本次互動 MFA 表單選擇下一次讀取或儲存，也可指定項目 ID。未知開機時，只有這個持有設備私鑰的會話，可以在一分鐘內完成一次符合意圖的 item 請求。同意「儲存」且未指定 ID 可建立由編輯器新配置 ID 的項目。後續操作要求新 MFA，備份狀態輪詢不能使用這份授權。 |
| 24h | 在原會話及其他關卡仍有效時，可沿用至本次實際日常 MFA 的 T＋24 小時之前。重新解包本地 Vault 或查詢是否允許續期都不更新 T。 |
| per-use | 每次新登入要求互動 MFA。從建立該會話的 T 算起，恰滿 24 小時即拒絕，提前登出也終止該會話。每次揭示、複製或填寫的本地主密碼關卡由 SP05-04 接手。 |

## 從本機重跑

使用 Rancher Desktop 的既有 `kagishiro-sp04-local:ef40a320eef61e95` 映像、Chrome、Firefox、Python 與 Node。於儲存庫根目錄選兩個空閒回環埠和全新輸出檔，每個命令自建獨立 Compose 專案、TLS 身分、資料卷、瀏覽器設定檔及測試庫。測完會清理該輪專案。驅動以原試用版 Portal 的一次性本機測試碼操作可見表單；測試收件、時鐘與開機注入留在本機，無需外部服務。

```powershell
node tools/daily-policy/verify.mjs chrome chrome-daily-new.json 19863
node tools/daily-policy/verify.mjs firefox firefox-daily-new.json 19864
```

另以兩個新專案重跑客戶端時鐘對照。驅動只在該次請求的真實擴充頁改動測試用 `Date.now` 與預設格式化時區，並記錄原 DPoP 驗證層及日常會話層的拒絕結果。

```powershell
node tools/daily-policy/clock-browser.mjs chrome chrome-clock-new.json 19875
node tools/daily-policy/clock-browser.mjs firefox firefox-clock-new.json 19876
```

若要核對同一權威物件在兩個設備、三個會話交錯時的結果，在儲存庫根目錄以無網路容器執行以下指令。這九筆是政策對照，瀏覽器輸入與受保護項目實際讀寫仍以主驗收器觀測為準。

```powershell
$fixture = (Resolve-Path tools/daily-policy).Path
$policyPath = (Resolve-Path core/auth/daily-policy).Path
docker run --rm --pull never --network none --read-only --user 65532 --cap-drop ALL --mount "type=bind,src=$fixture,dst=/fixture,readonly" --mount "type=bind,src=$policyPath,dst=/policy,readonly" kagishiro-sp04-local:ef40a320eef61e95 /usr/bin/python3 -B /fixture/check_devices.py
```

獨立啟動服務時，把本目錄的 Compose overlay 疊在原 `core/infra/local/rancher/compose.yaml` 及 `trial.yaml` 上，設定 `KAGISHIRO_DAILY_SRC` 為本目錄絕對路徑，並沿用原映像、連接埠和固定來源擴充套件建置方式。管理 Unix socket 可用 `daily-provision` 對各測試公鑰設定一次初始檔位，將設定寫進來源 SQLite；未預設的設備採逐次檔。管理介面不發布 TCP 埠。用戶切換檔位由 SP05-04 實作。

驗收專案啟用 `KAGISHIRO_DAILY_ACCEPTANCE=1`，允許專用管理 socket 以 `daily-config` 更動合成權威時鐘、模擬開機週期及各組測試檔位。一般啟動預設關閉這項控制。公網頁面、擴充頁與請求附帶的客戶端時鐘、時區、開機識別均無法設定這三項值。日常會話與單次意圖只在本機驗證服務的記憶體保存；重啟服務後須重新登入。

單卡續期入口 `/daily/renew-check` 僅判定現有會話的續期資格。SP05-07 另驗刷新憑據的正常發放及撤銷。運行中的 API 仍使用原 SP04 短效權杖；本輪移動權威時鐘以觸及政策邊界，實際時間保持在該權杖有效期間。背景見證碼只回報一次瀏覽器背景生命週期的隨機別名，無權變更政策。[原始 Story](../../../docs/stories/sprint-05/sp05-03.md)
