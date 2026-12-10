# 本機 Rancher 與 Chrome 的整合操作指引

下列步驟適用於一個新的合成 Vault。在 Windows 專用 Chrome 設定檔操作，來源後端、雙通道收件器、備份及災備授權都在自己的 Rancher Desktop。全套核對會先寫獨立答案，再用真實 Chrome 依序操作並下載比對。從儲存庫根目錄執行。可用的本機映像、載入插件所需的 Chrome 旗標與套件摘要見[整合報告](../../../../docs/reports/sp07-int/README.md)。

## 從空白部署開始

1. 準備本機 Rancher 的 default context、已載入的 SP06 Linux 映像、Python、Node，以及離線配對工具目錄，內含 `authority`、`pair.wasm`、`wasm_exec.js`。若使用已快取的 Go 1.26 與模組，可以用 `python -B core/infra/local/chrome-devices/control.py compile <tools>` 重建。工具與映像均依本機架構選用。
2. 選一個未使用的測試埠、一個全新的專案名與新目錄。下例使用 PowerShell，安裝輸出與 Chrome 設定檔保留在 Owner 本機。

   ```powershell
   $install = '.trial/my-sp07-install'
   $tools = '.trial/sp07-04-tools'
   $pkg = '.trial/my-sp07-extension'
   $backup = '.trial/my-sp07-backup.json'
   $cli = 'core/infra/local/chrome-stack/local_stack.py'
   python -B core/infra/local/persistent-stack/stack.py install $install --project kg-my-sp07 --port 18443
   python -B $cli create-backup $install $backup
   python -B $cli prepare $install $tools $pkg
   ```

3. 用兩個專用 Chrome 使用者資料目錄代表甲、乙。各自信任此次安裝 CA，啟用 WebRequestSecurityInfo 並重開；在開發人員模式載入同一路徑 `$pkg/chromium`，保存載入的擴充功能來源為 `$extension`（含 chrome-extension://）。在兩台的設備頁核對部署與 Vault；兩台應各顯示不同設備指紋。[Chrome 信任設定](../../../../clients/chrome-plugin/README.md)
4. 依甲的公開 JWK 與指紋，以本機安裝端執行 `python -B core/infra/local/chrome-devices/control.py authorize $install`。以 `python -B core/infra/local/persistent-stack/stack.py codes $install` 取這次的本機 Owner 登入與 MFA 碼。依畫面在甲完成一次性首機授權、設定合成 Master Password。從設備頁進入「設定本機管理登入」，在可信插件頁確認並下載首機簽署的公開 JSON。[首機與雙通道指引](../chrome-devices/README.md)
5. 將下載檔路徑指定為 `$public`，執行 `python -B $cli enable $install $tools $backup $extension $public`。在甲開輸出的 HTTPS 回環網址 `/manage/`，按登入，在可信插件頁輸入 Master Password 及本機登入因素，回到原頁核對 Owner、部署、Vault 及設備清單。管理挑戰有效 60 秒，會話最長 15 分鐘。[管理操作](../management-web/README.md)
6. 甲在設備頁啟用加機驗證。乙用同一個 Master Password 發起配對，以 `python -B core/infra/local/chrome-devices/recipient.py $install $tools sms <request>` 及同命令的 `email` 各領一次本機碼。乙逐一確認、送審並顯示核對碼。甲核對請求、指紋、Vault 與乙顯示的碼，批准並送交金鑰；乙領取後在管理頁重新讀取，應看到甲、乙皆為 active。

## 線上寫入與保留卷重建

1. 在獨立筆記記下兩組合成登入欄位、自訂欄位，以及兩個同名不同內容檔案的長度與 SHA-256。甲在插件新增登入 item v1，記下 ID 與操作。首版寫入後執行 `python -B core/infra/local/persistent-backup/install.py install $backup`，由備份讀者驗真並建立簽署者綁定。空白卷可先啟動備份，第一筆已提交版本才有可驗真的基線。
2. 乙重新整理，按相同 ID 開啟並提交修改 v2。甲關閉詳情再從清單取回，逐欄比對，顯示密碼時再次驗密。在甲的「文件與附件」以新 ID 儲存第一個檔案與標題，再用同一 ID 更新第二份檔案及標題。記下兩版的操作與摘要。[一般 item](../chrome-items/README.md) · [文件與附件](../chrome-files/README.md)
3. 結束兩個 Chrome 程序。執行 `python -B $cli recreate $install $tools $backup $extension`，使用完整 Compose 配置重建來源的五個容器並保留原卷。用原路徑重開插件並重新登入，以相同 ID 拉取登入項目與文件 v2，下載附件比對。原安裝目錄、專用設定檔與未封裝插件的固定路徑須保留。

## 主庫隔離後逐版還原

1. 來源健康時，先確認乙撤銷前可讀，撤銷後原會話讀、寫與續期都被拒，甲仍 active。整合測試會呼叫正式 Portal 的登入、準備與簽署確認端點，記錄撤銷事件。用甲設備頁匯出的公開 JWK 啟動 `python -B core/infra/local/chrome-files/reader_host.py $install $pkg $backup $extension <甲公鑰.json> <讀者工作目錄>`。保持該程序運行，重新載入相同插件路徑，在來源仍健康時用甲釘選四個版本的檢查點、簽署者與讀者。[授權與保存範圍](../chrome-files/README.md)
2. 在 Rancher 僅停止這個備份專案會掛載主庫的 worker、snapshot（若另開 monitor，也停止它），與這個來源專案的五個容器。保持 destination、reader、獨立授權服務與設備目錄可用。以 `docker --context default ps -q --filter volume=<該安裝的主庫卷名>` 確認空輸出；保留所有卷。
3. 執行 `python -B $cli export-backup $backup <全新匯出目錄>`。在甲原設定檔開插件的「文件與附件」，選擇匯出目錄下的 portable。輸入 ID、固定版本、對應備份序號及原 Master Password，逐筆授權下載。依本指引寫入的順序，登入的 v1、v2 對應序號 1、2；文件的 v1、v2 對應 3、4。登入項目會下載含密碼的明文 JSON，附件會下載原始檔，請在 Owner 專用目錄操作。比對內容、操作識別與預先記下的摘要，再確認主庫使用中掛載數為 0。
4. 復原範圍是來源停用且原授權設備、備份與獨立設備目錄可用。整機或設備目錄遺失另依 D09 驗收。

## 重跑與複核

```powershell
python -Bu tools/sprint07-local/run.py .trial/my-sp07-int-evidence --binaries .trial/sp07-04-tools
python -B tools/sprint07-local/review.py .trial/my-sp07-int-evidence
```

第一條使用新專案、兩個空白設定檔及新的答案，並收回自己建立的測試容器與卷。第二條只需 Python 與 cryptography，可在來源停機後複算附件、版本回執、簽章及公開制品摘要。要複核已交付的證據，可省略第二條的目錄參數。

