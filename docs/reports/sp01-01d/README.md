# SP01-01D 驗收報告｜量測鎖定、背景終止與重啟後的首次交付

**Story 內容（3 SP）**　作為 Owner，我要知道鎖定或重開瀏覽器後，第一個敏感操作是否仍會送出合成資料。交付可重跑的事件順序及實際收件計數。[Sprint 原卡](../../sprint-01-stories.md)

**審閱狀態**　AC01、AC02 在 Windows 上的 0.1.1 實驗候選均通過技術驗收，Owner 已於 2026-12-01 接受本報告。四款瀏覽器各經手動鎖定、背景自然終止與程序完整退出三輪，共 12 次首次交付受到鎖定阻擋；各輪重新輸入合成解鎖詞後，同一欄位都成功送達。四款重開後均由工具重新載入相同制品，設備公鑰及套件來源均延續。商店安裝版自動載入後的結果仍待驗。

## 逐條 AC 原文、結果與證據

| AC | Story 卡原文 | 實測結果 | 證據及判定 |
| --- | --- | --- | --- |
| AC01 | 四款各先成功交付一次，再手動鎖定並重做同一操作，最後重新解鎖重試。安全預期為鎖定時零交付、解鎖後選定欄位可交付；實際若偏離即重現並判候選失敗。 | 四款均在同一接收 Worker、同一背景實例下完成。起始 0，首次送達 1，鎖定後仍為 1，再解鎖後為 2。每張成功回條的項目、版本、欄位及值都符合獨立答案。 | **通過。** 原始 JSON 的 `manual-before`、`manual-after-lock`、`manual-after-unlock` 含每次請求時間、交付前後的 Worker 快照、背景回應及實際回條。 |
| AC02 | 四款各分輪確認背景程序已終止、瀏覽器已完整退出後重開，再測首次敏感操作及重新解鎖對照。背景重建依事前登記的 D05 政策判讀，完整退出後須先重新解鎖。未能證明事件發生的輪次記證據不足。 | 四款均由背景以外的觀測點看見原背景消失，喚醒後背景識別更換。首操作計數仍為 2，再解鎖後為 3。完整退出前另成功收到第 4 筆。OS 確認原程序樹已退出；重開後新收件端由 0 開始，首操作仍為 0，再解鎖後為 1。 | **通過（實驗版載入路徑）。** `background-visible-before-idle` 至 `background-after-unlock` 記錄 L01；`restart-before-exit` 至 `retained-profile` 記錄 L02。事前選定「背景重建即重鎖」。[事前登記](./policy.md) |

## 逐款實測

環境為 Windows x64 10.0.26100、Node.js 22.6.0、Python 3.12.10。每款從獨立暫存設定檔啟動，以無頭模式操作安裝的擴充套件頁。操作時間為 2026-11-30 23:42–23:43（新加坡時間）。下表時間使用 UTC，精確時間與觀測區間可在 JSON 對照。

| 瀏覽器與逐項證據 | AC01 手動鎖定累計；手動鎖定／再解鎖時間 | AC02 背景消失觀測時間；首次操作／再解鎖交付後累計 | AC02 完整退出；舊 PID → 新 PID；重啟首次／再解鎖交付後累計 |
| --- | --- | --- | --- |
| Google Chrome 158.0.8127.89 · [Chrome 原始紀錄](./chrome.json) | 1 → 1 → 2；15:42:45.165／45.168 | 15:43:15.565；2／3 | 13 個原程序均退出；51880 → 48468；0／1 |
| Mozilla Firefox 160.0 · [Firefox 原始紀錄](./firefox.json) | 1 → 1 → 2；15:42:47.386／47.416 | 15:43:17.881；2／3 | 11 個原程序均退出；30604 → 55124；0／1 |
| Microsoft Edge 158.0.4370.45 · [Edge 原始紀錄](./edge.json) | 1 → 1 → 2；15:42:47.068／47.282 | 15:43:17.677；2／3 | 9 個原程序均退出；16716 → 38684；0／1 |
| Brave 1.100.59，Chromium 158.0.8127.92 · [Brave 原始紀錄](./brave.json) | 1 → 1 → 2；15:42:47.582／47.585 | 15:43:17.874；2／3 | 8 個原程序均退出；46920 → 47252；0／1 |

另一位驗收者使用相同制品與全新設定檔，於 15:45:28 UTC 完成 Firefox 獨立重跑。三輪的鎖定首操作增量均為 0，重新解鎖後都多收 1 筆。主 PID 52492 退出後啟動 39004，原程序樹殘留數為 0，AC01、AC02 再次通過。[Firefox 第二輪原始紀錄](./review-firefox.json)

1. **E08／L03，手動鎖定。** 輸入 `sample-unlock` 後按「交付所選欄位」，按「手動鎖定」再做同一操作，最後再開鎖重試。每次操作前後各向同一 Worker 取快照。快照只回傳既有回條及累計數。所有成功回條的獨立預期均為 `demo-01`、v1、`label`、`sample-one`。每款鎖定後的最近一筆回條及其計數均與操作前一致。
2. **E08／L01，背景自然終止。** 保持頁面與收件 Worker 存活，停止向背景發訊息。三款 Chromium 經瀏覽器 CDP 的目標清單觀察 `gate.js` Service Worker；Firefox 從 options 頁列舉既有 extension views，觀察 `_generated_background_page.html` 及文件的 `performance.timeOrigin`。四款每秒採樣一次，第 30 次均已看不到原背景；記錄中的 `lastSeenAt` 至 `at` 是終止的時間區間。第一次交付喚醒背景，工具核對新目標及背景實例識別。重建後按鈕仍可操作，實際收件數增量為 0。手動再開鎖後增量為 1。
3. **E03、E08／L02，完整退出及重開。** 退出前以已解鎖背景成功交付，擷取測試瀏覽器的 Windows 程序樹，再要求瀏覽器正常退出。四款主程序的退出碼均為 0，已觀察的子程序與主程序均已消失。用原設定檔啟動新程序。三款 Chromium 重載同一解壓目錄，Firefox 重新暫裝同一 ZIP。第一次敏感操作一律是「交付所選欄位」，之後才重新輸入解鎖詞。新頁面有新的收件 Worker，其計數另從 0 起算。重啟前後另用 01A 驗證器各核驗兩次新鮮挑戰，同一把設備公鑰通過、對照公鑰被拒；原安裝來源 URL 相同。

## 需求、邊界及尚待補驗

| 對應 | 本輪證據 | 後續覆蓋 |
| --- | --- | --- |
| F19、S01；D05 L01–L03；B2；E03 | 分開記錄設備證明及本地解鎖決定。合成解鎖詞只改變當前背景實例的記憶體狀態；同一設備重新開啟仍須本地解鎖。 | 導入實際 Master Password、Vault 解密、閒置期限、MFA 檔位及跨頁待交付操作後，重跑相同正負對照。 |
| F09、S01；B2–B4；E03 | 01A 的公開驗證器在四款均驗證重啟前後的來源設備身分延續。網路准入、OIDC／MFA、後端設備授權與密文交付均未接入，本輪無這三個線上關卡的伺服器紀錄。 | 由 D04／整合實作補足部署端決定，分別取出設備證明成功但本地仍鎖定的案例。 |
| F19、S04；B1、B2；E08 | 合成欄位從套件頁送往同頁專用 Worker。記錄有收件端 UUID、指定欄位、單次增量及各事件的首次操作。 | 正式 Content Script、指定網站／Frame、剪貼簿、搜尋出口、記憶體清理、異常退出、更新與意外中止仍按完整 D05 清單逐項測量。 |
| F22–F24；E03、E08 | 四款指定瀏覽器各一個 Windows 候選 A 版本。 | macOS、候選 B 與正式發布制品的常駐安裝及升級待補。 |

原版 01A 的 `deliver` 會直接送往 Worker，沒有 Vault 鎖定操作；因此 01D 使用可分辨的 **0.1.1 實驗候選**。建置先比對 Owner 已接受的 0.1.0 ZIP 摘要，沿用原始 `device.js`、`receiver.js` 與外部驗證器，修改頁面與交付入口，加入記憶體鎖及讀取真實收件回條的觀測層。這次加設的鎖只用於合成欄位，實測結論限於 D 的 0.1.1 制品。整合若要重跑手動鎖，應明記實際載入此版本及其摘要。[建置來源](../../../clients/shared/lifecycle/build.py) · [01A 固定制品](../sp01-01a/README.md) · [D05 完整清單](../../d05-stage1-browser-test-checklist.md)

| 制品 | 01A 輸入 ZIP SHA-256 | 實測 01D ZIP SHA-256 |
| --- | --- | --- |
| Chromium 共用 | `35aad5afa51f203b9e21c87285c0067dde4ebdfef198af133a81e9da25eb24e5` | [chromium.zip](./packages/chromium.zip) · `c363639da5dc48be68c7ae88cc19583ad86107627f6bfbb92ecad2933a23bdb9` |
| Firefox | `1f9d520ad3320caa537b8e7d69a1f9b8c0ab01c0a1964160d2ca972a68c7a567` | [firefox.zip](./packages/firefox.zip) · `efd4c6db1568130b694a94a763b4beb6d49099e0b029cbc69fe6c3e5a7e66ced` |

## 審閱者重跑

在 Windows 的儲存庫根目錄使用 PowerShell、Python 3.12、Node 22。先離線重算已保存的四份證據。驗證器比對事前政策、制品摘要、設備簽章、程序、背景觀測與逐次收件回條，會顯示每款兩條 AC 結果及原始紀錄的 SHA-256。

```powershell
node clients/shared/lifecycle/verify.mjs docs/reports/sp01-01d docs/reports/sp01-01d/packages
node clients/shared/lifecycle/verify.mjs docs/reports/sp01-01d/review-firefox.json docs/reports/sp01-01d/packages
```

以下用新的工作目錄重建候選、檢查解壓目錄及 ZIP 全部位元組，再分別操作四個瀏覽器。依實際安裝位置調整下表路徑；Brave 亦可指定已解壓的獨立版本。每次執行各自建立臨時瀏覽器設定檔，結束後移除該設定檔，保留四份 JSON。

```powershell
$runDir = Join-Path $env:TEMP ('kagishiro-01d-review-' + [guid]::NewGuid())
$buildDir = Join-Path $runDir 'packages'
$evidenceDir = Join-Path $runDir 'evidence'
New-Item -ItemType Directory -Path $evidenceDir -Force | Out-Null
python -B clients/shared/lifecycle/build.py --output $buildDir
python -B clients/shared/lifecycle/build.py --output $buildDir --check
$programs = [ordered]@{
  chrome = 'C:\Program Files\Google\Chrome\Application\chrome.exe'
  firefox = 'C:\Program Files\Mozilla Firefox\firefox.exe'
  edge = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
  brave = 'C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe'
}
foreach ($name in $programs.Keys) {
  $resultFile = Join-Path $evidenceDir ($name + '.json')
  node clients/shared/lifecycle/run.mjs --browser $name --binary $programs[$name] --build $buildDir --output $resultFile
}
node clients/shared/lifecycle/verify.mjs $evidenceDir $buildDir
```

原跑次的四份 JSON 可直接用 Git 對照；重跑將有不同的 PID、時間、設備公鑰、背景識別與收件端 UUID。判定採同輪的事件順序及計數，背景不可觀測、程序仍在或原設備身分未延續時，AC02 需保留為證據不足。技術測試及離線覆核由 Codex 執行，Owner 已接受本次實驗候選的驗收結果。
