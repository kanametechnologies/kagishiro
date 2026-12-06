# SP05-05 本機設備管理 Portal

單一 Owner 可在自己的本機 Portal 查詢設備、重新命名及撤銷選定指紋，並查看事件與通知。正式的 SP05-01／02 配對及 SP05-07 各路徑拒絕另有 Story。本卡用一次性的測試配置預置已登錄的甲與乙、待批准的丙，沿用 SP04 的回環 HTTPS Gateway、測試 Owner／MFA 簽發與 SP04 WebCrypto 設備金鑰程式。管理 Portal 沒有 Vault 密碼輸入欄位。

## 從乾淨環境重跑

在儲存庫根目錄執行下列命令。環境採用 Windows Rancher Desktop 的本機 Docker 引擎、既有 SP04 映像、Chrome、Node，以及與 SP04 相同的 Python 依賴。指定全新報告檔名。工具會建立專屬埠、專案、兩個隔離資料庫、設定檔及固定到該部署的簽署頁，驗收後清除本輪容器與卷。JSON 與 PNG 保存在指定目錄。

```powershell
python -B tools/device-admin/verify.py docs/reports/sp05-05/my-review.json
```

## 手動開啟 Portal

1. 在儲存庫根目錄，用一個全新的本機 Compose 專案啟動測試站。以下使用固定範例埠，若已被占用可換一個空閒埠。

   ```powershell
   $env:KAGISHIRO_LOCAL_IMAGE = 'kagishiro-sp04-local:ef40a320eef61e95'
   $env:KAGISHIRO_LOCAL_PORT = '18855'
   $deviceProject = @('compose','-p','kg-device-admin-demo','-f','core/infra/local/rancher/compose.yaml','-f','core/enrollment/device-admin/compose.yaml')
   docker @deviceProject up -d --wait --pull never
   $deviceCtl = @('exec','-T','backend','/usr/bin/python3','-B','/app/core/enrollment/device-admin/portal.py')
   $deviceTrust = '{}' | docker @deviceProject @deviceCtl trust | ConvertFrom-Json
   python -B tools/device-admin/kit.py .local-device-signer --origin $deviceTrust.url --deployment $deviceTrust.deployment
   ```

2. 使用測試用 Chrome 設定檔，核對部署的 CA 或從已受信的本機管理 socket 核對葉憑證 SPKI。下列命令只為這個新設定檔啟用指定葉公鑰的例外。首版試用的 `leaf_pin` 會先驗證 CA 摘要及主機，再計算 SPKI。

   ```powershell
   $leafPin = $deviceTrust | ConvertTo-Json -Compress | python -B -c "import sys,json;sys.path.insert(0,'tools/sprint04-trial');from stack import leaf_pin;x=json.load(sys.stdin);print(leaf_pin(x,int(x['url'].rsplit(':',1)[1])))"
   $deviceProfile = Join-Path $env:TEMP ('kg-device-demo-' + [guid]::NewGuid().ToString('N'))
   & "$env:ProgramFiles\Google\Chrome\Application\chrome.exe" "--user-data-dir=$deviceProfile" "--ignore-certificate-errors-spki-list=$leafPin" $deviceTrust.url
   ```

3. 在這個設定檔的 `chrome://extensions` 啟用開發人員模式，載入第 1 步的 `.local-device-signer` 資料夾，從擴充套件的選項頁開啟「設備操作確認」，保持該分頁開啟。頁面顯示甲的完整設備指紋。以下命令以甲的實際指紋和兩個合成設備公鑰指紋初始化一次。既有清冊會拒絕再次初始化。

   ```powershell
   $deviceA = Read-Host '貼上甲設備的公開指紋'
   $others = python -B -c "import sys,json;sys.path.insert(0,'core/auth/device-proof-lab');from protocol import new_key,thumbprint;print(json.dumps([thumbprint(new_key().public_key()) for _ in range(2)]))" | ConvertFrom-Json
   @{a=$deviceA;b=$others[0];c=$others[1]} | ConvertTo-Json -Compress | docker @deviceProject @deviceCtl fixture
   '{}' | docker @deviceProject @deviceCtl codes
   ```

4. 在管理頁填入本次本機登入碼、MFA 碼及甲的指紋。按「讀取設備與事件」，將此次操作字串貼到擴充選項頁，按「核對操作與目標」。核對部署、用途、目標與操作 ID 後，按「同意並簽署此操作」，將一次性證明貼回 Portal 並送出。清冊顯示甲、同名乙與丙及已完成配對的固定輸入事件。改名或撤銷前，Portal 及擴充頁均會顯示選中的目標。主密碼及 Vault 明文均不參與這份管理權證明。
5. 若送出撤銷後回覆遺失，按「查回上次操作」。重新登入後也能依同一操作 ID 取回回執，SQLite 的權威序號及事件 ID 應相同。畫面列出 Vault 讀、寫、續期、配對批准、災時讀取五個路徑的觀測；本卡這五條實際路徑的確認數為零，權威事件維持可查。
6. 在撤銷前執行 `docker @deviceProject stop receiver` 可暫停通知，再執行 `docker @deviceProject start receiver` 恢復。配對及撤銷事件在 Portal 都可查；重新查詢後，背景補送成功的通知會顯示「已送達」。一般停機使用 `docker @deviceProject down` 並保留資料卷。重新開啟原專案可用新登入碼、原 Chrome 設定檔及簽署頁繼續查詢。

## 權威資料與測試邊界

SQLite 在同一耐久交易內寫入目標狀態、原操作、單調事件序號及待投遞事件。每次操作由當前測試 Owner 會話及已登錄的非匯出設備私鑰共同授權。90 秒內的一次性挑戰綁定 HTTPS origin、部署、Owner、目前設備、目標、用途、操作 ID 與新名稱。待批准及撤銷設備無法執行管理操作。收件器只透過該專案的 Unix socket 接收事件代號及類別，保存狀態與投遞次數。外部不公開管理 socket 或通知端點。

SP05-07／08 接線後，各消費路徑須在實際拒絕且核對相同目標、權威序號及事件 ID 後，才可登記該路徑的觀測。已交付 Vault 的撤銷效果另依各卡取證。本卡用獨立暫存資料庫與明示的合成觀測驗證 1/5 與 5/5 的呈現；實際測試資料庫保存其真實觀測數。維護端提供的一次性預置與回覆中斷故障注入只在本機管理 socket 開放。[Story Card](../../docs/stories/sprint-05/sp05-05.md) · [SP05-05 驗收報告](../../docs/reports/sp05-05/README.md)
