# SP06-03A　從獨立入口唯讀開啟指定備份

本機演練使用一個已授權 Chrome 設定檔、一個來源和一個 Vault。來源主庫、原登入網頁及備份 worker 停止後，Owner 在原設定檔開啟獨立網頁、選擇版本並輸入原 Master Password。附件只有在驗證完成後才可下載。

## 另一名驗收者從這裡開始

在 Windows 專案根目錄，啟動 Rancher Desktop 的 Docker 引擎。需要本機 Chrome、Python（可匯入 `cryptography`）、Docker Compose，以及既有 Sprint 04 本機映像 `kagishiro-sp04-local:ef40a320eef61e95`。腳本比對完整映像 ID。演練使用新的合成資料、隨機 loopback 埠、獨立 Compose 專案與暫存 Chrome 設定檔。

1. 執行以下命令，將 `<新檔名>` 換成不存在的 JSON 檔名，`<驗收者>` 換成自己的非敏感識別。命令會等候驗收者選擇。

   ```powershell
   python -B core/infra/local/persistent-restore/verify.py <新檔名> --operator <驗收者> --pick
   ```

2. 等候終端列出 `available`。複製當輪的 `source`、`vault`、`item`，自行選擇 `version` 為 1 或 2，以一行 JSON 輸入。例如 `{"source":"列出的來源","vault":"列出的 Vault","item":"列出的 item","version":1}`。同一輪只有一個 Vault 和一筆 item。此固定案例的來源序號等於版本號。
3. 驅動程式透過一般 Chrome 的資料夾選擇欄讀取實際匯出。它替測試 Owner 在頁面輸入在該輪首次建庫時使用的隨機主密碼。另以錯誤主密碼、撤銷等條件重試。執行完成後開啟輸出的 JSON。
4. 核對 `selected` 以及 `accepted[].item/version`。以 `expected` 比對四欄 SHA-256 和附件名稱、長度、SHA-256。以 `manifests` 比對 `candidateManifest`、`authority[].manifest`，確認有相同目標的 `allowed` 和 `read-complete`。在 `denied` 檢查至少一筆拒絕，應有 `fieldsDelivered: 0` 和空的 `attachments`。確認 `logScan.matches` 為零及 `cleaned` 為真。

若要跑兩版完整矩陣，省略 `--pick`；`--version 1` 或 `--version 2` 選擇負向對照的版本。驗收腳本只在新檔出具成功紀錄，每輪會清理該輪資源。實際的來源、容器掛載與公開摘要可從[驗收報告](../../../../docs/reports/sp06-03a/README.md)追溯。

## Owner 的災前材料

| 材料 | 保存位置和用途 |
| --- | --- |
| 原 Master Password、原瀏覽器設定檔 | Owner 記得主密碼。設備持有證明使用預先保存在相同 loopback origin 的 IndexedDB、不可匯出的 P-256 私鑰。保留同一主機、設定檔、hostname 和頁面埠。 |
| 已核對來源的還原頁及固定公開設定 | `format=web-device`。災前由可信部署確認 `source`、`vault`、`ownerSpki`、`archivePublic`、`cut`、`baseline`、`verifierPublic`，另保存設備指紋對核准 loopback verifier 的 `deviceAuthorities` 對照。清單摘要使用 SHA-256，公鑰採 Base64。 |
| 可攜密文備份 | 透過目的端唯讀角色匯出 `signer.pub`、`baselines/<cut>.json`、截至所選序號的 `versions/<seq>.json` 與該版本援引的所有 `objects/<sha256>`。包含 item、附件及加密金鑰封套。另保存欲取回的 item ID、版本與來源序號。 |
| 獨立即時授權 | verifier 保持可讀的 SP05 設備目錄 `devices.sqlite`、該設備 `current.json`、固定 `scope.json` 及 verifier 簽章金鑰。控制端負責依最新事件將當前授權狀態同步給 verifier，並提供有效期限。缺檔、過期、設備已撤銷或序號落後會拒絕。 |

`compose.yaml` 的 `pages` 只讀掛載公開頁面，`verifier` 只讀掛載上述身分、授權、目錄與程式。兩者僅發佈於 127.0.0.1。獨立目的端與其唯讀憑證請參閱[目的端指引](../backup-destination/README.md)。取得備份檔案的讀取權，與在可信客戶端上取得當前設備授權，是兩個分開驗證的步驟。

## 在已準備的設備上操作

1. **災前準備**。用 `python -B clients/disaster-restore/package.py <公開頁面目錄> <可信公開設定.json>` 建立頁面。從預定還原頁的固定 origin 開啟 `/prepare-device.html`，按下準備設備鍵，交給部署管理程序的只有輸出的公鑰和指紋。經原 Owner 的可信程序綁定已授權設備，將核准的映射寫入公開設定並重新打包到相同 origin。此頁只準備本機設備鍵，沒有設備登錄 API。演練的 `verify.py` 以 SP05 已配對目錄資料建立這項前提。
2. **核對路徑**。進入 `http://127.0.0.1:<災前固定頁面埠>/restore.html`。選取對應的來源與 Vault，再選擇整個可攜備份資料夾；核對來源、Vault 與災前紀錄一致。
3. **讀回**。輸入 item ID、版本、該版的來源序號及原 Master Password，再按「驗證並唯讀開啟」。先驗證備份簽章、基線與版本鏈，設備鍵簽署一次性挑戰；原主密碼於瀏覽器解開金鑰封套。核對內容與附件後，按「關閉並清除內容」撤回頁面內的附件連結、清空欄位。使用者另外下載的檔案由使用者管理。
4. **拒絕演練**。同一份備份改用錯誤主密碼重試，應顯示「拒絕：local-unlock」、無四欄內容及下載連結。其他拒絕原因及對照檔詳見報告。

此卡驗證 SP04 網頁封套與 SP05 災時授權的固定可攜案例。新常駐來源產生的 A/L 封套與三張卡在同一部署的相容性留待整合驗收。主密碼可在瀏覽器離線驗證，設備及新鮮度檢查約束的是交付的可信客戶端；持有整份密文的人仍可在其他程式對主密碼做離線猜測。所有設備遺失後的新設備恢復屬另一個流程。

## SP06-03B／04 使用的 CLI 設備

常駐 stack 的免插件 CLI 產生 A/L 封套，Owner 的設備簽章鍵與解鎖材料保存在加密設定檔。兩張卡的驗收器會啟動本機 03A verifier，使用獨立設備目錄和預先固定的公開信任資料。呼叫 `read_version(archive, pins, target, deployment, profile_path, password)` 時，可信客戶端使用與網頁相同的程式驗證簽章、清單鏈、三階段設備授權及解密內容。它從目的端可攜副本取得 item、包裝鍵封套與附件，從原設備設定檔取得簽章鍵與解鎖材料。讀完後再次向 verifier 確認當前授權，才回傳四欄與附件摘要。

此路徑使用本機 Python、Node.js（本輪為 22.6.0）及 Rancher。測試收集的識別、版本與摘要可供比對。主密碼透過本機子程序的標準輸入傳遞。03B／04 的單卡操作指引會建立所需的隔離環境與合成資料。[CLI 讀取介面](./native_reader.py) · [讀取及解密流程](./native-read.mjs)
