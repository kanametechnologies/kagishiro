# 本機管理登入

在首台已授權的 Chrome 上開啟本機管理頁。Master Password 在可信插件頁輸入，管理頁只取得該次用途的會話。此版本使用本機身分服務的「逐次使用」檔位。

## 一次性設定

沿用 SP07-04 的本機 Rancher 專案、Chrome 解壓套件路徑及專用設定檔。空白安裝先完成首機註冊。已授權設備的簽署鍵留在原設定檔。[首機註冊](../chrome-devices/README.md)

1. 在儲存庫根目錄執行下列指令。把 `$package` 指向含 `chromium`、`chromium.zip` 與 `checksums.json` 的生成套件目錄。這一步核對原制品、更新原路徑的插件，並更新逐檔 SHA-256 清冊。

   ```powershell
   $install = '.trial/my-persistent-vault'
   $tools = '.trial/my-pair-tools'
   $package = '.trial/my-device-extension'
   python -B core/infra/local/management-web/install.py prepare $package
   ```

2. 在專用 Chrome 的擴充功能管理頁重新載入原插件。在設備頁按「核對部署並開啟設備操作」，點「設定本機管理登入」。可信頁核對安裝 CA、伺服器憑證、部署與 Vault，輸入原 Master Password 後產生並下載 `kagishiro-management-public.json`。下載檔含部署、設備與管理確認公鑰，以及首機對這些資料的簽章。管理確認私鑰由原密碼與本機材料包裝保護。
3. 本機安裝者選擇剛下載的公開檔，執行下列指令。啟用器比對安裝身分與目錄中的原首機、驗證公鑰及簽章，保存原部署的公開管理綁定並輸出管理網址。同一份綁定可重新啟用，已配置其他功能的自訂 Compose 專案須保留其先前的組合。

   ```powershell
   $public = Join-Path $env:USERPROFILE 'Downloads/kagishiro-management-public.json'
   python -B core/infra/local/management-web/install.py enable $install $tools $public
   ```

## 日常登入與登出

開啟安裝器輸出的 HTTPS 回環網址，路徑為 `/manage/`。點「用 Master Password 登入」後，已安裝的插件會開啟可信確認頁。核對用途、部署及 Vault，輸入 Master Password、本機 Owner 登入碼及本次日常 MFA 碼，點「確認登入」。本機合成身分服務的兩個因素可由 `python -B core/infra/local/persistent-stack/stack.py codes $install` 領取。確認完成後，Chrome 返回原管理頁並顯示目前設備及其狀態。整段登入不需要手動傳遞權杖或會話。

管理挑戰有效 60 秒，管理會話從簽發起最長 15 分鐘。取消、到期、登出或關閉原頁後，可從管理網址重新開始。管理頁與可信確認頁的責任、拒絕案例及本機證據詳見驗收報告。macOS 的視窗切換、CA 信任及實機操作另待驗證。[SP07-05 驗收報告](../../../../docs/reports/sp07-05/README.md)
