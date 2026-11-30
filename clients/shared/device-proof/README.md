# SP01-01A 設備證明實驗套件

用一份合成記錄觀察設備金鑰簽署、錯誤公鑰拒絕及指定欄位的收件結果。每次自動執行建立獨立瀏覽器設定檔。本輪套件只在擴充套件頁內運行，使用本地測試驗證器及專屬的收件 Worker。所有操作使用合成資料。[Story 與 AC](../../../docs/sprint-01-stories.md) · [實測報告與固定套件](../../../docs/reports/sp01-01a/README.md)

## 建立與核對套件

以下 PowerShell 命令從儲存庫根目錄執行。本輪使用 Python 3.12 及 Node.js 22，工具均只用標準函式庫。建置目錄須為新目錄。兩次命令會列出四個 ZIP 的 SHA-256。第二次也會比對實際安裝用的展開目錄與來源檔逐一相符。

```powershell
$build = Join-Path ([IO.Path]::GetTempPath()) ('kagishiro-build-' + [guid]::NewGuid())
python clients/shared/device-proof/build.py --output $build
python clients/shared/device-proof/build.py --check --output $build
```

## 自動重跑

選一個已安裝的實際瀏覽器執行檔。下例使用 Chrome。Firefox、Edge、Brave 分別將 `$target` 改為 `firefox`、`edge`、`brave`，並填入對應執行檔。每次取新的輸出檔名可保留歷次紀錄。Chromium 系列從展開目錄安裝，Firefox 從 ZIP 暫時安裝；兩者均在新設定檔使用真正的擴充套件頁。自動執行結束時關閉該次瀏覽器並清理該設定檔。

```powershell
$target = 'chrome'
$binary = 'C:\Program Files\Google\Chrome\Application\chrome.exe'
$result = Join-Path $build ($target + '-' + [guid]::NewGuid() + '.json')
node clients/shared/device-proof/tools/run-browser.mjs --browser $target --binary $binary --extension "$build/$target" --archive "$build/$target.zip" --fixture clients/shared/device-proof/verification/alternate-item.json --output $result
if ($LASTEXITCODE -eq 0) { node clients/shared/device-proof/verification/verify.mjs $result }
node --test clients/shared/device-proof/verification/verify.test.mjs
```

執行器從擴充套件的輸入控制項分別送兩個獨立產生的 32-byte 挑戰，實際觸發證明及欄位交付，將公開結果寫入 JSON。離線驗證器用來源與對照公鑰重算每次簽章，核對本輪挑戰及收件的獨立預期值。單檔模式要求該款的兩次收件皆有證據。Firefox 160 的自動選檔受限，因此本次 Firefox 單檔會顯示缺少換檔回執。依 Story 的跨瀏覽器判定請使用報告中的四檔命令，門檻為四款都收到內建資料及至少一款實際換檔成功。驗證器 exit code 0 為通過，1 為未達該模式的判據，2 為用法或輸入檔錯誤。[跨瀏覽器重跑命令](../../../docs/reports/sp01-01a/README.md#固定制品與重跑入口)

## 手動查看與清理

1. 在專用空白設定檔中，Chrome、Edge 或 Brave 打開擴充套件管理頁，啟用開發人員模式，選擇「載入未封裝項目」及該瀏覽器的展開目錄。從套件詳細資料開啟「擴充功能選項」。Firefox 在 `about:debugging#/runtime/this-firefox` 選「載入暫時附加元件」，選取 Firefox 目錄的 `manifest.json`。初次安裝會開啟實驗頁。
2. 在「設備公鑰」產生證明。要由外部指定挑戰，可用 `node -p "require('node:crypto').randomBytes(32).toString('base64url')"` 產生一個新值，貼入後操作。重新產生另一個挑戰，同設定檔應看到相同來源公鑰、不同挑戰及錯誤公鑰拒絕。
3. 在新頁面按「交付所選欄位」，核對 `demo-01 / 1 / label / sample-one / 1`。再選本機的 [alternate-item.json](./verification/alternate-item.json) 並交付，核對 `review-02 / 7 / label / review-seven / 2`。末欄是本頁收件 Worker 實際收到的次數。重新開頁會重設該計數。
4. 關閉實驗頁，從擴充套件管理頁移除套件，再移除這次建立的測試設定檔。自動執行保留的 ZIP、建置目錄及公開 JSON 可留作複驗，審閱完可按所建位置清理。

ECDSA P-256 私鑰與獨立 AES-KW 金鑰以不可匯出型態存入本設定檔的 IndexedDB。解包測試只驗證本地合成 AES 資料金鑰的用途。這張 Story 的來源身分由測試環境指定；設定檔複製、同步、鎖定及正式部署的授權各有後續 Story。[D05 驗證範圍](../../../docs/d05-stage1-browser-test-checklist.md)
