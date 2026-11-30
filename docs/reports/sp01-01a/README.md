# SP01-01A 驗收報告｜在四款瀏覽器建立可重跑的設備證明

**Story 內容（3 SP）**　作為瀏覽器測試者，我要從乾淨設定檔建立合成設備、核對是哪把公鑰完成證明，並能看見合成欄位是否送達，以便其餘三張卡共用相同觀測方法。交付固定版本的實驗擴充套件、驗證器、安裝與清理說明及單筆測資。

四款瀏覽器為 Chrome、Firefox、Edge 與 Brave。後續測試會用同一套工具觀察設定檔複製、瀏覽器同步及鎖定後的行為。 [Sprint Story 卡](../../sprint-01-stories.md) · [實驗套件 v0.1.0 與操作說明](../../../clients/shared/device-proof/README.md)

**審閱狀態**　兩條 AC 通過技術驗收，Owner 已接受本報告。

## 逐條驗收條件（AC）與結果

| AC 與對應編號 | Story 卡原定的操作與通過條件 | 實際結果與證據 | 技術判定 |
| --- | --- | --- | --- |
| **AC01** · F09、S03、E03 | 四款瀏覽器各以來源實例完成一次新鮮設備證明。驗證器用來源公鑰核驗成功，改用另一個合成設備的公鑰則拒絕。逐款記錄可用的簽署與適用的解包能力。 | 四款各完成兩輪，8 次來源公鑰驗簽均成功，8 次對照公鑰核驗均遭拒。四款均完成簽署與本地合成金鑰解包。[逐款核驗](./acceptance.json) · [金鑰用途紀錄](#四款瀏覽器的原始證據) | **通過** |
| **AC02** · F22–F24、E08 | 四款各可觸發合成欄位交付並讀到收件計數。在至少一款換入指定的本地測試檔，收件端回報的項目版本及欄位與獨立答案相符，供整合時換入 S1、L。 | 四款交付內建資料後收件次數均為 1。Chrome、Edge、Brave 換檔後收到第 2 筆，項目、版本、欄位與值均吻合。Firefox 的自動換檔未量測。[逐款收件結果](./acceptance.json) | **通過** |

測試及技術複核由 Codex 執行，Owner 決定是否接受交付。最終輪於 2026-11-30 22:54（新加坡時間）完成。環境為 Windows x64 24H2 build 26100.9711、Node.js v22.6.0、Python 3.12.10。瀏覽器均使用全新的暫存設定檔，在無頭模式操作實際安裝的擴充套件。

## 四款瀏覽器的原始證據

| 瀏覽器與實測版本 | 正確公鑰成功／錯誤公鑰拒絕 | 內建收件 | 本機換檔收件 | 原始紀錄 |
| --- | --- | --- | --- | --- |
| Google Chrome 158.0.8127.89 | 2/2、2/2 | v1，第 1 筆 | v7，第 2 筆 | [Chrome JSON](./chrome.json) |
| Firefox 160.0 | 2/2、2/2 | v1，第 1 筆 | 未量測，見下方限制 | [Firefox JSON](./firefox.json) |
| Microsoft Edge 158.0.4370.45 | 2/2、2/2 | v1，第 1 筆 | v7，第 2 筆 | [Edge JSON](./edge.json) |
| Brave 1.100.59，Chromium 158.0.8127.92 | 2/2、2/2 | v1，第 1 筆 | v7，第 2 筆 | [Brave JSON](./brave.json) |

四款均核對瀏覽器品牌、正在執行的擴充套件 ID、頁面來源與套件版本。Brave 的引擎回報 Chrome 版本字串，其執行檔產品及頁面所見品牌均為 Brave。該次使用官方 Windows x64 ZIP，下載檔 SHA-256 為 `902781a8defb5331a15fdc2bdc062af00302bd90047171e7377d07208830d44e`。[Brave 原始發布](https://github.com/brave/brave-browser/releases/tag/v1.100.59)

## AC01 如何核驗

1. 執行器在瀏覽器以外隨機產生兩個不同的 32-byte 挑戰，逐一輸入實驗頁。瀏覽器使用 IndexedDB 裡本實例的 ECDSA P-256 私鑰，以 SHA-256 簽署當次挑戰。兩次回應均核對本輪送出的值。
2. 獨立的 Node 驗證器讀取原始 JSON 的公開挑戰、簽章與兩把公鑰，重新驗簽。它檢查來源與對照公鑰不同、兩次挑戰互異且順序相符、同設定檔兩次使用同一來源公鑰。四個乾淨設定檔亦各有不同的來源公鑰。
3. 四款分別嘗試用 Web Crypto 匯出設備簽署私鑰及另一把 AES-KW-256 金鑰，均收到拒絕。後者在本機包裝、解包一把合成 AES-GCM 金鑰，並用解包結果解密測試位元組，逐位元組比對成功。這項能力由瀏覽器實測，Node 獨立核驗的是公開簽章。硬體綁定、跨設備金鑰交付及設定檔副本是否可冒用，皆超出本 Story 證據範圍。[設備金鑰實作](../../../clients/shared/device-proof/extension/device.js) · [獨立驗證器](../../../clients/shared/device-proof/verification/verify.mjs)

## AC02 如何核驗

獨立答案存於驗證器。每次在擴充套件頁觸發「交付所選欄位」後，由獨立 Worker 計數並回傳實際收到的資料。更換測資的輪次使用瀏覽器的檔案選取介面。驗收時逐一比對下列五個欄位。[收件者](../../../clients/shared/device-proof/extension/receiver.js) · [指定換入的測試檔](../../../clients/shared/device-proof/verification/alternate-item.json)

| 操作 | 項目 | 版本 | 欄位 | 值 | 累計收件 |
| --- | --- | ---: | --- | --- | ---: |
| 新頁面交付內建測資 | demo-01 | 1 | label | sample-one | 1 |
| 同一頁選取本機 JSON 再交付 | review-02 | 7 | label | review-seven | 2 |

**Firefox 的實測限制。** Firefox 160 允許安裝套件並操作其選項頁，但 WebDriver BiDi 對該頁面的檔案選取回覆 `input.setFiles: The command does not support browsing contexts in privileged scope`。原始紀錄保留錯誤和空的換檔回執。這次觀測只適用於此自動化操作。Firefox 人工選檔的結果仍待實測。AC02 指定至少一款通過換檔，已有三份獨立紀錄符合。

## 初次執行、修正與複驗

首輪 Chrome、Edge、Brave 已完成兩條 AC。Firefox 首輪已安裝套件，但 WebDriver 直接導向擴充套件 URL 遭拒，當輪無 AC 回執。調整後，Firefox 套件在初次安裝時自行開啟選項頁，執行器定位該頁並核對 runtime ID。Firefox 測試子程序在臨時設定檔以本機回環連線啟用 `MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1`，用於實際操作該擴充套件頁。Chromium 系列使用私有除錯管線。最終輪四款全部重跑；上述選檔限制仍保留。[首輪 Chrome](./round-01/chrome.json) · [首輪 Edge](./round-01/edge.json) · [首輪 Brave](./round-01/brave.json) · [Mozilla 測試程序設定](https://firefox-source-docs.mozilla.org/remote/Prefs.html#remote-system-access-check-enabled)

## 固定制品與重跑入口

| 測試制品 | SHA-256 |
| --- | --- |
| [Chrome、Edge、Brave 共用 ZIP](./packages/chromium-0.1.0.zip) | `35aad5afa51f203b9e21c87285c0067dde4ebdfef198af133a81e9da25eb24e5` |
| [Firefox ZIP](./packages/firefox-0.1.0.zip) | `1f9d520ad3320caa537b8e7d69a1f9b8c0ab01c0a1964160d2ca972a68c7a567` |
| [本機替換測資](../../../clients/shared/device-proof/verification/alternate-item.json) | `7b6d715007cc623689e11fced96fd872db1d3a02ab05d6ddf80f0c385fc84152` |

四份原始紀錄已在 Node 端重新核驗，驗證器另有 11 項回歸測試，11 項均通過。反例包括錯誤簽章、未簽發或重複的挑戰、收件內容或次數不符、瀏覽器品牌重複，以及把缺少的檔案回執計為成功。以下兩行可在儲存庫根目錄重現判定。要重新採集瀏覽器證據，請依套件說明操作。這些 ZIP 供開發驗收，正式渠道簽章屬 D11 的後續驗證。[逐款機器判定](./acceptance.json) · [操作與清理說明](../../../clients/shared/device-proof/README.md)

```powershell
node clients/shared/device-proof/verification/verify.mjs docs/reports/sp01-01a/chrome.json docs/reports/sp01-01a/firefox.json docs/reports/sp01-01a/edge.json docs/reports/sp01-01a/brave.json
node --test clients/shared/device-proof/verification/verify.test.mjs
```

**Owner 審閱決定**　已接受。SP01-01B、01C、01D 使用本卡的固定套件並行驗收。[Sprint 01 狀態與相依表](../../sprint-01-stories.md)
