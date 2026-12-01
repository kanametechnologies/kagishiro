# SP02-02 驗收報告｜在 Chrome、Firefox 雙向核對密碼向量

**Story 內容（3 SP）**　作為使用不同瀏覽器的 Owner，我需要確認，在 Chrome 寫入的登入記錄及二進位附件可以用 Firefox 讀回，反方向亦然。這張卡比較 A 的 Owner 共用日常材料及 B 的逐設備日常包裝。對應 D01 V04、F04、F11、S02、S03、B2／B5 與 E01。[原 Story](../../sprint-02-stories.md) · [可攜格式 v1](../../../clients/shared/vault-envelope-lab/FORMAT.md)

**本地判定：AC01、AC02 皆通過，待 Owner 審閱。** 在兩種候選及兩個傳送方向中，同一紀錄由版本 1 換成版本 2 時，另一款瀏覽器都讀到相應內容。首輪 48 筆收件觀測，複驗 64 筆。複驗包含 8 次固定向量成功、8 次新密文成功、24 次負例零交付及 24 次緊接在負例後的成功重讀。[首輪實測](./run-01.json) · [複驗逐筆結果及八份公開新密文](./run-02.json)

## AC01　固定向量與兩端新產生的密文

> A、B 各以 Chrome 產生、Firefox 讀回，再交換方向。四個組合均核對指定項目 ID、版本、非 ASCII 合成欄位與附件逐位元組摘要，與 SP01-02 獨立答案完全一致。驗固定向量與兩端新產密文時分列結果。

兩份快照指定的登入項皆為 `P3`，標題為「旅途入口」，使用者名稱為「丙」。完整五欄的 UTF-8 編碼摘要在 S1（版本 1）為 `0af050dbfad70f61b756e32903e52a7b61bdbd5a3a296926dc2e3203c4e1e98f`，L（版本 2）為 `a77910aba737c025c99405be45a92b74a60783ca5d9a97938c3d2bec5d19bdeb`。兩份快照的 `att-01` 都包含 12 bytes，逐位元組計算的 SHA-256 為 `997e1c3bb93a897334b882b4883a65c4a95cfd2b9666a08d35cb70615d6aaaea`。每次成功收件均比對這些預期值與接收瀏覽器實際解出的值。[SP01-02 獨立答案](../../../test-fixtures/vault-history/review/answers.json)

| 候選 | 寫入 → 讀取 | 接收端打開 SP02-01 固定向量 | 接收端打開對方瀏覽器新密文 |
| --- | --- | --- | --- |
| A | Chrome → Firefox | S1、L 各 1/1，答案相符 | S1、L 各 1/1，答案相符 |
| A | Firefox → Chrome | S1、L 各 1/1，答案相符 | S1、L 各 1/1，答案相符 |
| B | Chrome → Firefox | S1、L 各 1/1，答案相符 | S1、L 各 1/1，以乙設備包裝讀回 |
| B | Firefox → Chrome | S1、L 各 1/1，答案相符 | S1、L 各 1/1，以甲設備包裝讀回 |

**AC01 複驗通過。** 8 份新密文有 8 個不同 salt，日常包裝與兩個資料封包合計 28 個不同 nonce。兩輪間觀測到的 salt 和 nonce 均無重複。事後以 SP02-01 的獨立 Node 讀取器驗回複驗保存的 8 份新密文，各自取得正確版本的完整記錄及附件摘要。[收件證據與 freshEnvelope](./run-02.json) · [離線複核入口](../../../clients/shared/browser-envelope-lab/verify.mjs)

**固定向量的來源。** SP02-01 已用 Python 產生 A、B 兩案的 S1 與 L 日常包裝。每個接收瀏覽器先以自己的測試角色讀回這兩份快照。測試入口核對四個檔案的既有 SHA-256，預期答案另外取自 SP01-02 的答案檔。按 LF 核對該答案檔的 SHA-256 為 `f2a2251e13251829dc995c2a06b58a95ec9f1049dea1ee53f779d0f9168093e4`。[固定向量及摘要](../sp02-01/run-01/evidence.json) · [獨立答案](../../../test-fixtures/vault-history/review/answers.json)

**新密文的來源。** Chrome 代表設備甲，Firefox 代表設備乙。每輪由寫入瀏覽器開自己的已授權日常包裝，從 SP01-02 的合成來源資料加密，為新 salt 及各封包 nonce 使用瀏覽器安全亂數。B 的每台設備只用自己的日常材料為本輪 salt 重包裝既有 Vault Key；兩端交付包裝及密文。這項安排以兩端皆已取得合法日常包裝為前提。實際配對與設備金鑰保護由其所屬 Story 驗收。[寫入、包裝與接收程式](../../../clients/shared/browser-envelope-lab/envelope.js) · [輸入快照](../../../test-fixtures/vault-history/snapshots)

## AC02　錯誤輸入、收件數及回正

> 每案每方向分別只更換金鑰、Vault 關聯或一處密文。各負例都得到明確拒絕，明文接收數為 0，原版本未改；回到原有效輸入再度成功。

| 單次變更 | 預期最先拒絕的位置 | 觀測方法 |
| --- | --- | --- |
| 只改接收設備日常材料的一個 bit | 日常 Vault Key 包裝 `daily-vault-key-authentication` | 同一份資料密文及原 salt、密碼和設備槽 |
| 只改接收方預期 Vault | 表頭 `vault-context` | 已固定的實際檔案與其他所有可信欄位不變 |
| 只改附件密文第一個 byte 的一個 bit | 附件 `attachment-authentication` | 記錄可完成 GCM 驗真，附件無法驗真。兩者均通過後才呼叫接收端 |

接收端在擴充套件本地記憶體按 Vault／候選／快照記錄最後一次成功收到的版本與累計筆數。原始證據為每個案例保留讀前、讀後值與交付增量。錯誤輪不包含明文收件項目。[跨端執行器及斷言](../../../clients/shared/browser-envelope-lab/run.mjs)

**AC02 複驗通過。** 首輪每一方向、每一候選的 S1 與 L 各經過三個獨立拒絕，即每類 8 次、總計 24 次。8 格恢復原有效輸入後全部成功。複驗在每個負例之後立即重讀，24 次均成功交付一次；每個負例均命中上表指定位置、增量為 0，版本及原始密文摘要保持一致。兩輪紀錄均保留，可按候選、寫入端、讀取端與快照定位到每個操作。[首輪逐案結果](./run-01.json) · [複驗逐案結果](./run-02.json)

## 環境、證據與重跑

兩輪由 Codex 測試代理在 Windows x64 build 26100、Node v22.6.0、Python 3.12.10 執行。首輪為 **2026-12-01 21:57:46–22:03:58**，複驗為 **22:00:09–22:07:58**（皆為新加坡時間）。兩輪使用彼此獨立的臨時設定檔，重建套件的版本皆為 0.2.0，兩輪摘要一致。

主驗收者 Codex 於同日 **21:59:41–22:07:30** 另以新設定檔執行相同兩款瀏覽器與套件，8 格共 64 筆觀測均通過。該輪保留了收件結果、密文摘要與 nonce；可供獨立讀取器重開的實際密文另存於測試代理的複驗檔。主驗收者也已重跑該檔的離線複核。[主驗收者瀏覽器重跑紀錄](./reviewer.json) · [可供重開的合成密文與收件紀錄](./run-02.json)

| 實測瀏覽器 | 測試角色 | 本機重建套件 SHA-256 |
| --- | --- | --- |
| Google Chrome 158.0.8127.89 | 設備甲 | `a6341197e49ff1ebbafdcd007974bba97d5b7a723cfa731f6782ce89d0ec37ec` |
| Mozilla Firefox 160.0 | 設備乙 | `c272167c0d677cd948dbd185f1e6ec766c14163f943135083792705145cc8a92` |

兩個實際安裝的瀏覽器均以 headless、全新臨時設定檔執行。執行器核對瀏覽器品牌、安裝 ID、擴充來源與版本。Chrome 使用私有 CDP 管線；Firefox 以本機 WebDriver BiDi 安裝臨時擴充套件並操作它的選項頁。測試擴充套件宣告 `connect-src 'none'`。本輪以記憶體傳遞合成資料，未測雲端網路、產品 Vault 的持久儲存或設備撤銷。[既有瀏覽器執行器](../../../clients/shared/lifecycle/browser.mjs) · [打包器及固定依賴](../../../clients/shared/browser-envelope-lab/build.py)

套件使用瀏覽器 WebCrypto 的 HKDF-SHA-256、AES-256-GCM，以及 scrypt-js 3.0.1，配置為 N=32768、r=8、p=1。從 npm 公開發行包取用原始 `scrypt.js` 與 MIT 授權，建置時驗兩檔 SHA-256。發行包的 SHA-512 SRI 為 `sha512-cdwTTnqPu0Hyvf5in5asVdZocVDTNRmR7XEcJuIzMjJeSHybHl7vpB66AzwTaIg6CLSbtjcxc8fqcySfnTkccA==`。這是指定格式的互通實驗；正式 KDF、效能和獨立密碼審查仍待決。[上游專案](https://github.com/ricmoo/scrypt-js) · [固定發行包](https://registry.npmjs.org/scrypt-js/-/scrypt-js-3.0.1.tgz) · [第三方授權](../../../clients/shared/browser-envelope-lab/vendor/LICENSE.txt)

從 repo 根目錄執行，結果檔必須使用新檔名。Windows 使用已安裝的 Chrome 與 Firefox，亦可分別用 `KAGISHIRO_CHROME`、`KAGISHIRO_FIREFOX` 指向這兩款瀏覽器的執行檔。執行端需能啟動本機無頭瀏覽器，Python 只用標準函式庫打包，重跑時無須下載程式庫。

```powershell
node clients/shared/browser-envelope-lab/run.mjs docs/reports/sp02-02/run-owner-01.json
node clients/shared/browser-envelope-lab/verify.mjs docs/reports/sp02-02/run-owner-01.json
```

第一行在兩個瀏覽器內實測。第二行可獨立審閱完成的複驗紀錄，使用 SP02-01 的 Node 讀取器再打開 8 份實際由瀏覽器產生的公開合成密文，核對獨立答案、各負例的收件狀態及新 salt／nonce。[離線複核程式](../../../clients/shared/browser-envelope-lab/verify.mjs) · [獨立讀取器](../../../clients/shared/vault-envelope-lab/reader.mjs)
