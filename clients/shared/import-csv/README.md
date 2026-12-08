# 在本機為 1Password 或 macOS「密碼」準備 CSV

從已登入的 Kagishiro Windows 客戶端讀取本機 Rancher Vault。每個目標各有一份差異預覽及一個指定的明文檔。匯出程式需要既有 SP06-01 設備設定檔與 SP06-07 操作確認金鑰。Windows 11 本機 NTFS 是本次驗過的輸出環境。[Story 與驗收報告](../../../docs/reports/sp06-10/README.md)

```powershell
$tool = 'clients/shared/import-csv/convert.py'
$deploy = 'D:/Kagishiro/installation/deployment.json'
$device = 'D:/Kagishiro/owner.enc'
$policy = 'D:/Kagishiro/local-owner-policy/policy-key.wrapped.json'
python -B $tool $deploy $device $policy 1password 'D:/OwnerExports/1password.csv'
python -B $tool $deploy $device $policy apple-passwords 'D:/OwnerExports/apple-passwords.csv'
```

選擇只有 Owner 可讀、位於本機且未納入同步或備份的既有目錄。登入後，先核對完整輸出路徑、每筆項目的 ID、版本、對應的 CSV 記錄號碼、欄位名稱及會捨棄的附件。預覽顯示的記錄號碼含第一筆欄名，多行筆記仍計為一筆。接受本次差異後，重新輸入原 Master Password。若範圍、來源版本或授權時限有變，重新預覽。已存在的檔案受防覆寫保護。成功後保留本機回執的操作 ID、目標、路徑與 SHA-256，核對匯入完成後刪除明文 CSV。

| 目標 | 在目標程式的核對方式 |
| --- | --- |
| 1Password | 在專用空庫進行官方 CSV 匯入，忽略首筆欄名，依預覽記錄號選 Login、Credit Card 或 Secure Note。依欄名分配欄位，將筆記正文映射至 Notes。記錄實際使用的匯入器、日期及可見版本、匯入前後筆數，再逐項開啟讀回。Desktop 套件版本與網站匯入器版本分別登記。[1Password 匯入指引](https://support.1password.com/import-1password-com/) |
| macOS「密碼」 | 在專用 macOS 測試帳戶開啟「密碼」，選擇從檔案匯入。核對網站與有對應網站的 App 各自的 URL、帳密、標題及備註。若要判定 App 原生關聯，另核對該 App 是否出現在目標記錄或可於該 App 使用；單靠匯入網站記錄不能確認此關聯。記錄 macOS 版本、App 版本、匯入摘要與任何略過原因。[Apple 匯入指引](https://support.apple.com/en-ae/guide/passwords/mchl2f1a184c/mac) |

兩種 CSV 都只寫入預覽中標示已映射的文字欄。附件、原始項目 ID、歷史版本及自訂欄位不寫入 CSV。Apple 候選格式保留空的 OTPAuth 欄；現有 Kagishiro 項目模型沒有專用 OTP 欄。CSV 是明文，請用目標匯入器直接讀取，避免經過會重新解讀公式、日期或前導零的試算表。需要保留附件的完整匯出可使用 [SP06-09 加密格式](../vault-export/README.md)。

驗收重跑會建立獨立來源與備份，並在 `.trial/sp06-10/<project>/Owner Selected` 留下兩個含合成資料的明文檔，供專用庫實際匯入。公開紀錄只保留欄位名稱、代號、比對結果與整檔摘要。重跑輸出選一個尚不存在的 JSON 路徑。

```powershell
python -B clients/shared/import-csv/acceptance.py .trial/sp06-10-repeat.json
```
