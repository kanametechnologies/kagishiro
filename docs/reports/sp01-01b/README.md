# SP01-01B　驗證設定檔副本能否沿用原設備身分

**審閱結論**　四款瀏覽器的來源在正常關閉、原地重開後，仍可用原公鑰驗過新挑戰，並能打開關閉前的同一份合成加密資料。另建的獨立對照，其 8 次簽章全部遭對應的來源公鑰拒絕。同機同帳戶另有四組公開偏好複製成功的收件紀錄。三種隔離邊界的完整副本均缺少設備證明與 Vault 解鎖觀測，AC01 證據不足。AC02 的獨立對照子項通過，副本異常複驗條件仍無法判定。Owner 已於 2026-12-01 接受本報告，01B 兩條 AC 繼續列待驗，D05 候選仍待驗證。

## Story 內容與驗收標準

**Story 內容**　作為設備授權設計者，我要查清設定檔被複製時，副本是否仍能用原設備的金鑰，才能判斷該候選提供的保護。交付每款瀏覽器的來源與副本核驗結果。**Story Points　2。** 使用 SP01-01A 的固定套件及驗證器。D05 K02，F09、F19、S01、S03。[Story 卡](../../sprint-01-stories.md#sp01-01b驗證設定檔副本能否沿用原設備身分) · [K02 驗收清單](../../d05-stage1-browser-test-checklist.md)

| AC | Story 卡原文 | 實測結果與證據 | 判定 |
| --- | --- | --- | --- |
| AC01 | 四款各依 K02 比對來源與隔離副本，分列同機同 OS 帳戶、同機不同帳戶及異機結果。來源的當次證明須有效；記下每個目標能否產生以原公鑰核驗通過的證明，及能否沿用原解鎖能力。 | 四款來源各有兩個由驗證器先發出的挑戰，8/8 簽章以各自來源公鑰核驗成功。另輪四款來源原地重開後均能產生有效的新證明、解開同一份合成密文。同帳戶實測普通設定到達。下表 12 組副本的原身分、原解鎖能力均未知。[來源核驗](./independent-controls.json) | **證據不足** |
| AC02 | 以獨立建立的對照設備重跑。對照僅以自己的公鑰通過。副本若能使用來源身分，以同版重現並記候選失敗；來源或對照本身無法驗證時，該輪保留證據不足。 | 四款對照各自新建金鑰，8/8 以自己公鑰通過、8/8 以來源公鑰拒絕。反向交叉核驗也有 8/8 拒絕。缺少完整副本能否沿用來源身分的觀測，無法判定是否觸發同版異常複驗。[雙向核驗及公鑰指紋](./independent-controls.json) | **獨立對照通過；整條證據不足** |

## 來源與獨立對照的實測

2026-11-30 15:38–15:39 UTC 在同一 Windows 11 24H2 x64、build 26100.9711 帳戶執行。每款各啟動兩次固定的 01A 執行器，每次建立及清理新的暫存設定檔。每個設定檔自行產生設備金鑰，先後接收兩個外部 32-byte 挑戰。8 個設定檔共使用 16 個不同挑戰。以下指紋為公開 P-256 點的 SHA-256 前 12 個十六進位字元，完整指紋及驗簽結果可離線重算。[完整核驗結果](./independent-controls.json) · [驗證器](../../../clients/shared/profile-controls/verify.mjs)

| 瀏覽器實測版本 | 來源指紋／對照指紋 | 來源／對照各以自身公鑰通過 | 對照簽章以來源公鑰拒絕／反向拒絕 | 原始公開紀錄 |
| --- | --- | --- | --- | --- |
| Chrome 158.0.8127.89 | `2941c7143b35`／`ca92561ed65b` | 2/2、2/2 | 2/2、2/2 | [來源](./observations/chrome-source.json) · [對照](./observations/chrome-control.json) |
| Firefox 160.0 | `7ff2e49d9b1d`／`4b625cf1ece7` | 2/2、2/2 | 2/2、2/2 | [來源](./observations/firefox-source.json) · [對照](./observations/firefox-control.json) |
| Edge 158.0.4370.45 | `4020e202569d`／`3aee1d305fda` | 2/2、2/2 | 2/2、2/2 | [來源](./observations/edge-source.json) · [對照](./observations/edge-control.json) |
| Brave 1.100.59，Chromium 158.0.8127.92 | `a7850d5e2ee5`／`dc01071a47c4` | 2/2、2/2 | 2/2、2/2 | [來源](./observations/brave-source.json) · [對照](./observations/brave-control.json) |

原始紀錄中的 `story: SP01-01A` 是固定工具的標識。本輪使用新產生的紀錄。每次簽章也在擴充套件頁內以臨時對照公鑰核驗；上表交叉核驗實際採用**另一個獨立設定檔的穩定公鑰**。驗證器以 Node.js v22.6.0 重算 ECDSA P-256／SHA-256、核對簽章與事先發出的挑戰，並核對執行中套件身分與接受的封裝摘要。將 Chrome 的公開來源紀錄當作對照輸入時，離線驗證器回傳退出碼 1，指出兩端公鑰及挑戰重複。獨立設備實驗涵蓋本機金鑰產生與持有證明。Owner 實際批准加機、Gateway 判定及後端授權仍需整合證據。

## AC01 的來源原地重開對照

同日 15:47 UTC 另開四個暫存來源，每款在同一設定檔第一次啟動、正常關閉後再開一次。兩次啟動的程序 ID 不同，主程序退出碼均為 0，執行器未強制終止。每次發兩個新挑戰，兩次使用相同公鑰，重開後另以第一次觀測的公鑰直接核驗末次簽章。每款只在第一次啟動以該設定檔的 AES-KW 設備金鑰包裝合成內容金鑰、以 AES-GCM 加密隨機測試字串。關閉前和重開後各用原地的設備金鑰解包同一個信封並核對完整測試字串。[重開測試](../../../clients/shared/profile-controls/reopen.mjs)

| 瀏覽器 | 首次／重開後程序 ID | 原公鑰驗重開後新簽章 | 同一信封解密，關閉前／重開後 | 信封 SHA-256 前 12 碼與證據 |
| --- | --- | --- | --- | --- |
| Chrome | 47796／12844 | 通過 | 相符／相符 | [`2be8b2387ef3`](./observations/chrome-source-reopen.json) |
| Firefox | 49628／15828 | 通過 | 相符／相符 | [`855cd65605a1`](./observations/firefox-source-reopen.json) |
| Edge | 47980／34140 | 通過 | 相符／相符 | [`6295dd22c2ed`](./observations/edge-source-reopen.json) |
| Brave | 55408／21564 | 通過 | 相符／相符 | [`6f7315228056`](./observations/brave-source-reopen.json) |

兩次均從相同的 A 套件檔及來源設定檔啟動。Firefox 透過 BiDi 暫時安裝相同套件；各款兩次的擴充套件 ID 與來源相符。此正向對照測到原地金鑰的簽署與解包能力；產品的 Master Password 解鎖、設備授權、Vault 項目交付與副本隔離仍各有獨立驗收條件。

## AC01 的 12 組隔離邊界

表內「來源證明」表示副本對該輪新挑戰的簽章能否以**來源**公鑰通過。「原解鎖」表示副本能否沿用來源的解鎖能力、讀出同一個原先受保護的合成 Vault 項目。

| 瀏覽器 | 同機同 OS 帳戶 | 同機不同 OS 帳戶 | 異機 |
| --- | --- | --- | --- |
| Chrome | 普通設定到達；來源證明、原解鎖均未觀測。[收件](./observations/chrome-language.json) | 待驗，欠第二 Windows 帳戶；兩項均未觀測。 | 待驗，欠第二台機器；兩項均未觀測。 |
| Firefox | 普通設定到達；來源證明、原解鎖均未觀測。[收件](./observations/firefox-language.json) | 待驗，欠第二 Windows 帳戶；兩項均未觀測。 | 待驗，欠第二台機器；兩項均未觀測。 |
| Edge | 普通設定到達；來源證明、原解鎖均未觀測。[收件](./observations/edge-language.json) | 待驗，欠第二 Windows 帳戶；兩項均未觀測。 | 待驗，欠第二台機器；兩項均未觀測。 |
| Brave | 普通設定到達；來源證明、原解鎖均未觀測。[收件](./observations/brave-language.json) | 待驗，欠第二 Windows 帳戶；兩項均未觀測。 | 待驗，欠第二台機器；兩項均未觀測。 |

**同帳戶已觀測的搬移範圍。** 在瀏覽器第一次啟動前，把只含公開語言偏好的合成設定檔案放入兩個空目錄。每款另開一個空白基準實例，以相同本機 HTTP 收件端記錄 `Accept-Language` 的第一個語言。基準為 Chrome、Edge、Brave 的 `en-gb` 與 Firefox 的 `en-us`，四款的來源及目標都回報預置的 `eo`。每組兩份設定檔案的 SHA-256 相符。此測試使用三個獨立暫存目錄，搬移內容僅含語言欄位，未涵蓋擴充套件的設備資料。[公開偏好測試](../../../clients/shared/profile-controls/public-setting.mjs)

先導輪嘗試以開機首頁的造訪作為收件訊號。四款的來源和目標在各 12 秒觀測窗均無首頁請求，故保留原始紀錄，以獨立語言測試提供到達證據。[Chrome](./observations/chrome-public-setting.json) · [Firefox](./observations/firefox-public-setting.json) · [Edge](./observations/edge-public-setting.json) · [Brave](./observations/brave-public-setting.json)

**同帳戶仍缺的實測。** 缺少涵蓋擴充設備狀態的副本目標、該目標對新挑戰的判定，以及副本解鎖原 Vault 項目的收件結果。固定 01A 套件的 `unwrapVerified` 只驗本次新建測試資料；上方原地重開輪另保存同一份合成加密信封做跨程序核對。套件尚缺 Master Password 解鎖狀態及受保護 Vault 項目的讀取入口。另一帳戶與異機除欠缺相對應環境，也需要相同的驗收觀測點。[01A 設備實驗](../../../clients/shared/device-proof/extension/device.js) · [E03／E08 紀錄欄位](../../d05-stage1-evidence-record.md)

## 需求、證據與複核

| 追溯 | 本輪可複核 | 仍缺判定依據 |
| --- | --- | --- |
| F09、S01、S03；D05 K02；B2、B3、B4；E03 | 四款來源及獨立對照的公開設備證明、獨立核驗器的正負結果。 | 每個目標在有效 Owner 會話與相同准入條件下的設備證明、Gateway／後端的設備授權及密文交付，連同獨立加機批准與合法讀取對照。 |
| F19、S03；D05 K02；B2；E08 | 每款來源／對照的本機金鑰用途、公開識別，同一來源正常重開後再解密同一合成信封，及同帳戶普通偏好的複製收件。 | 各種副本在鎖定／解鎖起點下，能否沿用來源權利讀出指定受保護項目，以及收件端實際收到多少筆。若任一未授權副本能代表來源，需要同版第二輪證據才能依 AC02 記候選失敗。 |

從儲存庫根目錄可用下列命令複核公開證據。輸出 `independentControlsPassed: true` 的範圍為四組獨立設備對照。重收新證據時依 01A 的建置、逐檔核對及啟動方式，為每款各執行兩次，把新檔放入另一個目錄，命名為 `<browser>-source.json` 及 `<browser>-control.json`。覆核時已核對 Chrome／Edge／Brave ZIP 摘要為 `35aad5afa51f203b9e21c87285c0067dde4ebdfef198af133a81e9da25eb24e5`，Firefox 為 `1f9d520ad3320caa537b8e7d69a1f9b8c0ab01c0a1964160d2ca972a68c7a567`。[01A 重跑說明](../../../clients/shared/device-proof/README.md) · [接受的固定套件](../sp01-01a/README.md)

```powershell
node clients/shared/profile-controls/verify.mjs docs/reports/sp01-01b/observations
```

重跑來源原地重開時，指定同款瀏覽器執行檔、已逐檔核對的 01A 套件目錄及新的輸出檔名。下例沿用 01A 建置說明中的 `$build`。其餘三款將 `chrome` 及執行檔改為受測瀏覽器。

```powershell
$browserExe = 'C:\Program Files\Google\Chrome\Application\chrome.exe'
$observation = Join-Path $build ('source-reopen-' + [guid]::NewGuid() + '.json')
node clients/shared/profile-controls/reopen.mjs chrome $browserExe $build $observation
```
