# 災時唯讀客戶端

Owner 在可信本機客戶端選取 SP04-05 的完整可攜匯出目錄，輸入 item ID、來源序號、item 版本與原 Master Password，按「驗證並唯讀開啟」。畫面可查看四個登入欄位，並下載該版的附件。關閉會清除所有欄位、檔案選取和附件連結。擴充模式使用原瀏覽器設定檔中的設備私鑰與 Owner 包裝材料；本機網頁模式從原網頁 Vault 的已包裝標頭解出 Owner 簽署金鑰。[首批目的端與匯出說明](../../core/infra/local/backup-destination/README.md)

## 災前準備

- 將受信的資料來源 ID、Vault ID、備份目的端 Ed25519 公鑰、已知基準的切點和清單摘要、災時驗證端的回環 URL 與公鑰，放進客戶端設定。免插件模式另固定原網頁標頭的 Owner 公鑰。這些公開值須在正常服務期間經 Owner 的部署管道取得。災時讀取包的程式和這份設定均屬客戶端信任起點。
- 第二個 Rancher 服務運行 `core/infra/local/disaster-reader/verifier.py`。以唯讀掛載提供 `/identity/{scope.json,signer}` 與獨立的 `/authorization/current.json`。前者給出預期來源、Vault、允許的客戶端 origin 和已授權的 P-256 公鑰，以及驗證端 Ed25519 私鑰。後者是分開保管的同一公鑰、狀態與有效期限。管理者以原子取代檔案更新授權狀態。此單卡使用 Owner 預置的當前狀態；後續部署須另外確立其更新及時性。
- `package.py <目錄> <公開設定.json>` 建置本機唯讀頁。擴充模式把頁面加到相同擴充身分下，讓 IndexedDB 可載入原先註冊的不可匯出金鑰。免插件模式可在新的空目錄產出頁面，由本機唯讀 HTTP 服務提供。驗收器在獨立且一次性的測試設定檔及套件建立這些材料，保留原試用服務及使用者設定檔。

## 讀取時如何驗證

1. 本機客戶端取得災時驗證端簽署的一次性挑戰，核對隨機 nonce、用途、部署來源、Vault、item、版本和來源序號。驗證端每次操作都重讀當前狀態；撤銷、缺失、逾期均拒絕。
2. 客戶端驗證目的端固定公鑰、基準簽章與摘要，沿來源序號及同一 item 的前版摘要核對增量，準確選取要求的版本。使用該版本指定的原生 keywrap。擴充模式用原設備私鑰證明持有，之後以 Master Password 和 IndexedDB 中不可匯出的 Owner 包裝材料解出 Vault key。網頁模式以原 Master Password 開啟已驗真的標頭，以原 Owner 簽署金鑰回應挑戰。
3. 每個物件在本機比對簽署清單的長度與 SHA-256，item 用既有解密程式核對身份與版號。合成附件以 HKDF-SHA-256 從 Vault key 衍生 AES-256-GCM 金鑰，AAD 包含來源、Vault、item、版本與附件引用。全部解密後，驗證端再次核對目前授權及單次許可，畫面才公布整個版本。失敗清除畫面，Owner 可自行指定其他版本另行驗證。

簽署基準僅固定該切點，每次還原驗到使用者所選的版本；完整可信歷史比較留給 SP04-11。在這個本機配置中，Chrome、Rancher 管理者及 Owner 預置的信任起點屬於信任邊界；持有本地密文的第三者仍可對網頁原有的密碼包裝進行離線猜測。已下載至其他位置的明文附件由 Owner 管理。

## 獨立重跑

```powershell
python -B tools/backup-restore/verify.py docs/reports/sp04-06/local-review.json
```

若要複驗兩次，可讓一輪跑完，再用新輸出檔名啟動下一輪，共用同一 Windows 桌面時可避免兩個 Chrome 目錄選擇器競用前景。自動化先用原生目錄選取；Chrome 未展開目錄時，再以原生多檔選取取得同一目錄的真實檔案，把匯出相對路徑交給資料夾欄位。逐案 JSON 的 `selection` 指出哪一個入口成功。兩者都失敗時該輪停止並清理專案。

驗收使用現成 Rancher Desktop Moby 映像、Docker Compose、Chrome、Node 與本機 Python 環境中的 cryptography、websocket-client 及 PyJWT。指定新的輸出檔名。兩個來源各建立三個真實提交、獨立的基準和簽署鏈。驗收器先固定預期內容摘要，停機後才用目的端的唯讀角色匯出可攜檔。用乾淨的瀏覽器程序重開，故障案例使用隔離的可攜副本。本機實例只使用隨機測試專案、回環連線、測試合成資料與既有映像。[逐條報告](../../docs/reports/sp04-06/README.md)
