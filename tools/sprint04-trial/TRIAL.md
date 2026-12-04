# Kagishiro 本機試用指引

## 開始前

準備 Windows、已啟動的 Rancher Desktop（Moby）、Docker Compose、Chrome 或 Firefox。免插件試用只需要瀏覽器和 Rancher。擴充套件的專用設定檔啟動工具另用本機 Python、cryptography、PyJWT；自動驗收另用 Node 22 以上及 Python websocket-client。以下 PowerShell 指令從解壓目錄執行。套件固定連到 `https://127.0.0.1:18443`。請使用合成帳密。

```powershell
Get-Content SHA256SUMS | ForEach-Object {
  $hash,$file = $_ -split '  ',2
  if ((Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash -ne $hash) { throw "摘要不符 $file" }
}
docker load -i image.tar
$env:KAGISHIRO_LOCAL_IMAGE = 'kagishiro-sp04-local:ef40a320eef61e95'
if ((docker image inspect $env:KAGISHIRO_LOCAL_IMAGE --format '{{.Id}}') -ne (Get-Content IMAGE-ID)) { throw '映像 ID 不符' }
```

## 免插件網頁

```powershell
$web = @('-p','kagishiro-web-trial','-f','core/infra/local/web-demo/compose.yaml')
$env:KAGISHIRO_WEB_PORT = '18766'
docker compose @web up -d
```

開啟 [本機試用網頁](http://127.0.0.1:18766)。第一次輸入兩次自選 Master Password 建庫。登入後按「新增」，填標題、網站、帳號和密碼並保存。重新拉取檢查 v1，修改後保存並記下項目名稱、v2 和修改值。證據檔另列 SQLite 項目 ID。執行 `docker compose @web down` 再執行 `docker compose @web up -d`，重新整理、輸入原密碼、打開同一筆詳情並顯示密碼核對。網頁有獨立的測試卷，使用網頁提供的客戶端程式與本機測試會話。擴充套件的 Portal MFA、設備證明另由下段驗收。

## Chrome 或 Firefox 擴充頁

```powershell
$browser = 'chrome'  # 第二輪換成 firefox
$project = "kagishiro-trial-$browser"
$stack = @('-p',$project,'-f','core/infra/local/rancher/compose.yaml','-f','core/infra/local/rancher/trial.yaml')
$ctl = @('exec','-T','backend','/usr/bin/python3','-B','/app/core/infra/local/rancher/runtime.py')
$env:KAGISHIRO_LOCAL_PORT = '18443'
docker compose @stack up -d --wait
docker compose @stack @ctl trust
python -B tools/sprint04-trial/open.py $browser --project $project
```

1. 核對管理命令與啟動工具印出的部署 ID、網址、CA SHA-256，再核對 Portal 畫面的部署 ID。工具先驗證 TLS 鏈和回環主機名。Chrome 專用程序固定該部署的葉憑證公鑰，Firefox 專用設定檔只加入該部署的測試 CA。切換瀏覽器前先停止上一個專案，兩款瀏覽器各用一個空專案。
2. Chrome 於 `chrome://extensions` 開啟開發人員模式，按「載入未封裝項目」，選取解壓包內 `packages/chromium`。Firefox 於 `about:debugging#/runtime/this-firefox` 按「載入暫時附加元件」，選 `packages/firefox/manifest.json`。重開 Firefox 後從同一位置重新載入。四個欄位包含標題、網站、帳號及密碼。
3. 打開擴充套件，複製頁面顯示的設備指紋。在 PowerShell 執行 `docker compose @stack @ctl codes`，將本輪 Owner 碼、MFA 碼及設備指紋填入 Portal。取得 `connectionCode` 後返回擴充頁，輸入自選 Master Password 和連線碼。每次登入使用新碼；兩個模擬因素由本機管理端產生。請保留原瀏覽器設定檔。
4. 自選並記錄一組測試值，新增、保存 v1，按「重新拉取」核對四個欄位。修改密碼，保存 v2，再拉取核對。記下 ID、版本和修改後獨立預期值。備份欄顯示「備份未確認」。
5. 完全關閉專用瀏覽器。執行 `docker compose @stack down` 後 `docker compose @stack up -d --wait`，重新執行上方 `open.py`。核對原部署 ID 和設備指紋，取得新連線碼。先嘗試錯誤 Master Password，確認工作區鎖定、沒有項目欄位，再用原密碼登入，選擇同一 ID 拉取 v2。若連線碼到期，重做第 3 步。日常停止使用 `down` 以保留卷。
6. 同一設定檔開第二個擴充頁，各自用新的 Portal 連線碼解鎖並拉取 v2。一頁先改密碼保存，另一頁再提交不同修改，應顯示版本衝突。重新拉取應只看到勝出的 v3。人的獨立見證可記錄日期、瀏覽器、操作 ID、版本與核對結果，免記錄密碼。

## 重跑整合證據

先停止佔用 18443 的試用專案。每條命令產生新的專案、資料卷、瀏覽器設定檔和合成資料。Chrome 與 Firefox 順序執行。同一檔名的瀏覽器證據只寫一次。

```powershell
node tools/sprint04-trial/verify.mjs chrome chrome-review.json packages
node tools/sprint04-trial/verify.mjs firefox firefox-review.json packages
python -B tools/local-web/verify.py --image $env:KAGISHIRO_LOCAL_IMAGE --evidence web-review.json
```

完成後以輸出中的 `itemId` 連接畫面詳情、`browserTraffic.events[].op`、`before/after.receipts` 與 `before/after.rows`。各次執行具有獨立隨機的 ID 和測試值。套件 SHA-256 用來確認本次交付檔案一致性。正式通路簽章、備份還原與設備全失恢復各有獨立的驗證計畫。
