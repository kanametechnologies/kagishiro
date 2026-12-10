# 本機 Chrome 首機與追加設備

本機安裝者核對 Owner 與公開指紋。空白部署經私有安裝 socket 簽發單次首機授權；既有部署由原設備批准新設定檔。所有配對流量經同一 HTTPS Gateway，簡訊和 Email 各有獨立的 Rancher 本機收件容器。Master Password 在可信的插件或原 SP06 客戶端輸入。

## 啟用設備入口

使用已有的 SP06 常駐安裝資料夾。以下從儲存庫根目錄執行，將範例路徑換為本機安裝與空的輸出目錄。編譯使用已快取的 Go 1.26、模組及固定的本機映像。保留編譯目錄供後端掛載，保留插件解壓路徑及專用 Chrome 使用者資料目錄供日後重開。

```powershell
$install = '.trial/my-persistent-vault'
$tools = '.trial/my-pair-tools'
$package = '.trial/my-device-extension'
python -B core/infra/local/chrome-devices/control.py compile $tools
python -B core/infra/local/chrome-devices/control.py enable $install $tools $package
```

啟用器辨認 SP06 基線、SP07-02 或本卡已配置的後端，核對部署、原資料卷、Vault 與 TLS 身分。其他自訂 Compose 組合須保留原掛載與 Handler。用既有的 Chrome 專用設定檔信任本次安裝 CA 並啟用憑證資訊，載入 `$package/chromium`。到擴充套件的選項頁按「核對部署並開啟設備操作」。每次打開設備頁都重新核對。保持同一個解壓路徑，避免變更未封裝插件的瀏覽器識別。[設定檔與 CA 操作](../../../../clients/chrome-plugin/README.md)

## 空白部署

1. 在甲的插件取得設備指紋與公開 JWK；在安裝端確認部署、Vault 和預期 Owner。本機合成身分為 `owner-fixture`。用 `python -B core/infra/local/persistent-stack/stack.py codes $install` 取得本次 Owner／MFA 碼。
2. 執行 `python -B core/infra/local/chrome-devices/control.py authorize $install`。依提示分別輸入 Owner、公開 JWK、甲顯示的指紋及兩個碼。安裝端回傳只適用於甲、有效 90 秒的首機授權。兩端比對設備指紋。
3. 在甲的插件輸入 Master Password 與首機授權，選「設定或續辦首機」。回執包含設備、請求與 Vault。若提交前中斷，在授權有效期內以同一設定檔、密碼與授權續辦。若已提交但未看到回執，重開頁面，使用原密碼與新一組 Owner／MFA 碼，選「重新登入並核對成員資格」。
4. 需要再次加機時，在已註冊的甲重開設備頁，輸入原密碼與新一組日常登入碼，選「用目前首機啟用原密碼的加機驗證」。這會在該部署一次性登記 OPAQUE 驗證資料。

## 從既有 Vault 加入乙

1. 若原設備是 SP06 客戶端，以其**原加密設定檔**執行以下指令，依提示輸入原 Master Password 以及新一組本機 Owner／MFA 碼。若驗證資料已登記，直接進行下一步。

   ```powershell
   python -B core/infra/local/chrome-devices/sponsor.py enable $install .trial/my-owner.enc $tools
   ```

2. 用新的 Chrome 使用者資料目錄載入同一套件、核對部署。乙輸入原密碼，按「驗證主密碼並寄出兩個驗證碼」。記下請求編號。在本機安裝端分別執行下列命令取得此請求的簡訊及 Email 測試碼，在乙逐一確認。兩份收件碼各限取一次，過期須重新申請。

   ```powershell
   python -B core/infra/local/chrome-devices/recipient.py $install $tools sms REQUEST_ID
   python -B core/infra/local/chrome-devices/recipient.py $install $tools email REQUEST_ID
   ```

3. 乙選「送交舊設備批准」，再選「顯示新設備核對碼」。若原設備是 SP06，執行以下指令，逐一核對乙的請求、簽署與收件公鑰指紋；指令顯示已批准的編號。若原設備是 Chrome，在其設備頁核對同一請求與乙顯示的核對碼，明確批准後再選「將原 Vault 金鑰加密交付」。舊設備的核對與交付各使用新鮮日常登入碼及原密碼。

   ```powershell
   python -B core/infra/local/chrome-devices/sponsor.py approve $install .trial/my-owner.enc $tools
   ```

4. 在乙填入批准編號與原密碼，選「在新設備領取或續辦」。取得完成事件後，乙即可用自己的設備金鑰、原密碼及新一組本機日常登入碼核對成員資格。輸入既有登入 item ID，選「驗證密碼並讀回指定版本」可取得 Gateway 版本與本地解密後的欄位摘要。

本卡的日常驗收使用既有「逐次使用」檔位，Master Password 每次在本機解鎖，關閉頁面後重新登入。macOS 的 Chrome 政策、CA 信任、設定檔與設備金鑰跨重啟的實機結果列待驗。[Story 與 AC](../../../../docs/stories/sprint-07/sp07-04.md)
