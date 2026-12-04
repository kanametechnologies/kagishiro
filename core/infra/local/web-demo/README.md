# Kagishiro 本地網頁測試平台

開啟 [本機密碼庫](http://127.0.0.1:18765/)。使用一般瀏覽器分頁即可操作，客戶端程式與加密相依套件由本機提供。這個站點使用獨立的單一 Owner 測試庫與資料卷。

1. 首次開啟時，設定並確認自己的測試用 Master Password。保留這組密碼，之後可在同一台機器的其他瀏覽器登入同一份資料。
2. 按「新增項目」，填寫名稱、網站、帳號和項目密碼。按「保存」後會看到主庫回執版本 v1。
3. 從左側清單選取項目可查看詳情。按「顯示」揭示密碼，按「編輯」修改，保存後版本升為 v2。按「重新拉取」會從後端讀取最新資料。兩個分頁同時修改同一前版時，後提交者會看到版本衝突，可以先保留草稿內容再拉取新版。
4. 按「鎖定」會清除目前頁面上的明文，並通知同來源的其他分頁上鎖。重新整理後須再次解鎖。重建容器時保留同一個 Compose 專案和資料卷，即可使用原 Master Password 取回項目。

## 啟動與停止

在儲存庫根目錄使用 PowerShell。使用 Rancher Desktop 的 Moby 引擎及 SP04-01 的本機映像。若還沒有這個映像，可依[離線映像建置說明](../rancher/README.md)產生，將指令輸出的標籤填入下方第一行。

```powershell
$env:KAGISHIRO_LOCAL_IMAGE = 'kagishiro-sp04-local:ef40a320eef61e95'
docker compose -p kagishiro-web-demo -f core/infra/local/web-demo/compose.yaml up -d
```

一般停止使用下列指令。再次執行上方的啟動指令會掛回原資料卷。卷名為 `kagishiro-web-demo_vault`，刪除它會移除整個測試庫。

```powershell
docker compose -p kagishiro-web-demo -f core/infra/local/web-demo/compose.yaml down
```

## 測試邊界

這個測試站只綁定主機 `127.0.0.1`。首次建立時，瀏覽器產生獨立的 Vault 金鑰與登入簽署金鑰，以 Master Password 經 scrypt 派生的金鑰包裝。之後解鎖時，瀏覽器在本地解開金鑰並簽署一次性挑戰。後端用公開金鑰驗證後核發短效會話，讀寫項目須有有效會話。項目使用既有的客戶端加解密及密文版本儲存邏輯。資料卷保存密文、受保護的金鑰材料、項目 ID 和版本。網頁程式屬於此測試配置的受信元件，請用合成帳密試用。此配置沒有接入正式 Portal、設備註冊、MFA 或異構備份。完整資料卷仍可被用來離線猜測弱主密碼。

## 重跑操作驗收

驗收器使用本機 Chrome、Python 的 websocket-client 與既有容器映像。它會產生另一個 Compose 專案、空白卷和臨時瀏覽器設定檔，驗證建立、登入、保存、拉取、並行編輯、鎖定、錯密碼及容器重建後再登入。結束時清理該次專案的卷，供 Owner 試用的資料卷獨立保留。

```powershell
python -B tools/local-web/verify.py --image $env:KAGISHIRO_LOCAL_IMAGE
```
