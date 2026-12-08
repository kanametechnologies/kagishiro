# 本機常駐 Vault

SP06-01 提供單一 Owner 的 Rancher Desktop 測試部署。Windows 端使用 Python 3、`cryptography`、`PyJWT`、Docker CLI 和 Compose。以下 PowerShell 指令從儲存庫根目錄執行。每一個新安裝資料夾對應一個專案。日後啟停使用同一資料夾。

## 安裝及取得來源綁定

先啟動本機 Rancher Desktop 的 Moby 引擎。若本機尚無 SP04 的固定映像，可從已核對的 SP04-INT1 離線包載入。將最後一個參數換成解壓後的映像路徑。

```powershell
docker --context default load -i .trial/sp04-int1/kit/image.tar
$tool = 'core/infra/local/persistent-stack'
$owner = '.trial/my-persistent-vault'
$profile = ".trial/my-persistent-vault/owner-device.enc.json"
python -B "$tool/stack.py" install $owner --project kg-my-persistent --port 18443
python -B "$tool/stack.py" status $owner
```

選一個可用的回環埠及全新的 Compose 專案名稱。安裝器比對 `SHA256SUMS` 中的配置和執行程式，統一以 LF 計算，並核對本機映像完整 ID `sha256:ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b`。Compose 使用該 ID 和 `pull_policy: never`。摘要的信任起點是 Owner 已核對的本機版本。部署和 TLS CA 在首次安裝時產生，公開綁定寫入安裝資料夾的 `deployment.json`。請保留該檔、指定的專案卷、運行程式及映像。

| 狀態輸出 | 用法 |
| --- | --- |
| `project`、`volume`、`database` | 真正的 Compose 專案、來源命名卷與其內的 `enrollment.sqlite`，提供 SP06-02 掛載。 |
| `vault`、`source` | Vault 識別和來源庫中 `item_backup_cut.source_id` 的實值。綁定與驗收需同時比對。 |
| `deployment`、`url`、`caSha256`、`packageSha256` | 記下接收連線的部署、回環 TLS 入口、公開 CA 指紋與版本清冊摘要。 |
| `topology` | backend、gateway、receiver 的健康狀態、啟動時間、容器 ID、卷與埠。 |

只有 gateway 發布 `127.0.0.1` 的 TLS 埠。backend、receiver 各自使用無外網的網路命名空間。Owner 部署管理的 socket 只經本機引擎的容器管理權限存取。Gateway 上可登入的設備管理 Portal 仍要求 Owner 身分及 MFA，變更設備另需簽章。測試用 Owner／MFA 碼由本機短效身分服務發放。

## 免插件設備註冊與讀寫

下列每次設備操作之前，用 `codes` 產生一組新碼。互動時輸入同一個測試 Master Password、當次 Owner 碼與 MFA 碼。碼在使用後即失效，最長 90 秒。Master Password 只在本機解鎖測試設備設定檔及 Vault 金鑰。設定檔含加密的設備私鑰與日用金鑰材料，使用合成測資並將其保存在 Owner 專用目錄。

```powershell
python -B "$tool/stack.py" codes $owner
python -B "$tool/client.py" enroll $owner $profile
$item = [guid]::NewGuid().ToString()
python -B "$tool/stack.py" codes $owner
python -B "$tool/client.py" put $owner $profile --item $item
python -B "$tool/stack.py" codes $owner
python -B "$tool/client.py" put $owner $profile --item $item --previous 1
python -B "$tool/stack.py" codes $owner
python -B "$tool/client.py" get $owner $profile --item $item
```

每次寫入輸入標題、帳號、密碼與網站。CLI 先加密，再以登錄設備透過受釘選的 TLS 入口發送逐次 DPoP 證明。請以項目 ID、版本、操作 ID 和密文摘要核對寫入回執。讀取會在本機解密並顯示四欄，請留意終端顯示的測試密碼。另開終端時，重新設定路徑與原項目 ID 即可讀取。首台設備只需註冊一次。

## 停止、再次啟動與重建

```powershell
python -B "$tool/stack.py" stop $owner
python -B "$tool/stack.py" up $owner
python -B "$tool/stack.py" up $owner
python -B "$tool/stack.py" recreate $owner
python -B "$tool/stack.py" status $owner
```

日常 `stop` 保留容器和卷。`recreate` 更換容器並沿用卷。以原設備設定檔重新取得短效登入碼、讀取原 item。安裝程序可以關閉。正在執行的容器透過 `unless-stopped` 在本機引擎重啟後恢復。若 Owner 先手動停止專案，下次明確執行 `up` 才啟動。專案預設先啟用 backend 和 receiver，核對來源後才發布 gateway。引擎自動恢復時，各服務的啟動先後可能不同，請以三者健康且可用正確設備讀回 v2 判定就緒。

## 重跑獨立驗收

```powershell
python -B "$tool/verify.py" .trial/sp06-01/review-new
```

使用新目錄，程式另建專案和隨機回環埠。它啟動個別 CLI 程序，從空白完成登錄及兩次寫入，在測試專案注入另一個已配對設備的公開資料，然後經公開 HTTPS 讀取、簽署撤銷、重開 session 及驗證拒絕。輸出的 `evidence.json` 僅含公開識別、回執、狀態與雜湊。安裝資料夾和加密設定檔屬於本機合成測試資料。獨立引擎的完整驗收另加 `--engine-witness`。程式寫出 `ready-for-engine-restart.json` 後才停止該專用引擎。看到 `engine-offline-observed.json` 再啟動同一引擎。驗收程式只觀察容器自動恢復，不代為啟動。

VPS 可沿用服務配置、資料卷角色、設備客戶端與這些驗收步驟。主機檔案權限、開機啟動、外網入口和 TLS 都要在 VPS 另驗。此入口會檢查本機 Rancher 引擎與回環位址。[SP06-01 Story](../../../../docs/stories/sprint-06/sp06-01.md)
