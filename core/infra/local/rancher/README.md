# 在 Rancher Desktop 啟動本機首機註冊後端

此配置供單一 Owner 在 Windows 上驗證首機、受保護的密文讀取與容器重建。使用 Rancher Desktop 的 Moby 引擎、Docker Compose，及本機 Ubuntu WSL 已安裝的系統 Python 3、cryptography、PyJWT、CFFI、ldd。以下 PowerShell 指令從儲存庫根目錄執行。這個單卡測試版只讀取首機提交的合成密文。

## 首次啟動

1. 啟動 Rancher Desktop，確認 `docker version` 有 Server 欄位。`python -B core/infra/local/rancher/build_image.py` 會從本機 Ubuntu 的系統 Python、選定模組與所連結的共享庫，加上本儲存庫列明的程式，匯入本機 Moby。建置全程從本機讀取，輸出含輸入清冊摘要及映像代號。每次輸出映像會有獨立標籤。請保留所選映像供重建。
2. 在同一個 PowerShell 視窗執行下列指令。重開 PowerShell 後，將先前印出的映像標籤重新指定給 `KAGISHIRO_LOCAL_IMAGE`。首次選用的埠也要保留。

```powershell
$env:KAGISHIRO_LOCAL_IMAGE = python -B core/infra/local/rancher/build_image.py
if ($LASTEXITCODE -ne 0) { throw '本機映像建置失敗' }
$env:KAGISHIRO_LOCAL_PORT = '18443'
$stack = @('-p', 'kagishiro-local', '-f', 'core/infra/local/rancher/compose.yaml')
docker compose @stack up -d --wait
docker compose @stack ps
$ctl = @('exec', '-T', 'backend', '/usr/bin/python3', '-B', '/app/core/infra/local/rancher/runtime.py')
$trust = docker compose @stack @ctl trust | ConvertFrom-Json
$trust | Select-Object deployment,url,caSha256
```

3. 上一步經本機管理端取得的 `caPem` 是該部署的公開測試根憑證。獨立核對部署識別、網址與 CA 摘要。單卡驗收器會為連線載入這張 CA，同時驗證主機名。手動檢視登入頁時可用專用測試瀏覽器設定檔信任該 CA，避免修改作業系統的全域信任。Portal 網址是 `$trust.url`。
4. 需要本次短效測試登入材料時，執行 `docker compose @stack @ctl codes`，將輸出的 Owner 登入碼及模擬 MFA 碼輸入該部署的 Portal。任一欄錯誤或缺少會拒絕，使用後與到期後皆失效。缺碼時由管理端重新產生。兩碼均由本地測試身分服務供應，請勿將其貼入報告。入口啟動時只輸出公開信任資料。

## 停止與重建

```powershell
docker compose @stack down
docker compose @stack up -d --wait
docker compose @stack @ctl status
```

一般停止與重建沿用同一個 Compose 專案名稱及命名卷。保留 `vault` 卷可保留部署信任、授權驗證材料、SQLite 首機資料及密文。使用另一個專案名稱會得到不同卷。移除資料卷會刪除該部署，日常啟停使用上面的 `down`。工作階段與一次性登入碼在重建後失效，原設備需重新登入。

## 單卡獨立驗收

```powershell
python -B core/infra/local/rancher/verify.py --image $env:KAGISHIRO_LOCAL_IMAGE --output docs/reports/sp04-01/local-review.json
```

使用新檔名。驗收器為這一輪選新的本機埠、產生隨機專案名稱及測試設備，在空白部署用獨立管理輸出核對 TLS，執行本地登入與首機核准、受保護讀取、停止入口、保留原卷的容器重建，再次登入並讀回同一密文。它只清理這次自行建立的測試專案與卷。固定名稱的手動部署可以繼續使用。

gateway 只將綁定於主機回環位址的入口流量轉送至共享卷上的 TLS Unix socket。backend 使用獨立的 `none` 網路命名空間，SP03 的 HTTPS Gateway、資料授權、管理與 SQLite 皆位於其內部。管理控制只透過 `docker compose exec` 接觸私有 socket。每個空白卷產生獨立 CA、部署識別及持久驗證金鑰，原始資料卷由本機 Docker／Rancher 管理者保管。[逐條驗收報告](../../../../docs/reports/sp04-01/README.md)
