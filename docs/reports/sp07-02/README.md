# SP07-02 驗收報告｜讓 Chrome 套件綁定到指定的本機常駐部署

**3 SP，Owner 已接受本報告。AC01、AC02、AC03 在下列本機配置通過。** 兩輪各從兩個空白 Rancher 專案與一個全新 Chrome 設定檔開始。每輪 8 次實際插件操作，包括不信任 CA、原廠功能預設、三種已保存綁定的拒絕、成功與復原對照。兩輪全部 16 筆應用請求均為無憑證 GET。本卡驗到公開部署綁定；設備註冊及 Vault 內容讀寫另有相依卡。[原 Story Card](../../stories/sprint-07/sp07-02.md) · [正式輪證據](./acceptance.json) · [獨立輪證據](./independent.json)

**這張 Story 在做什麼。** Owner 從自己的 Rancher 安裝資料產生一份可核對的公開描述，離線建置 Chrome 擴充套件，再在實際插件頁確認對端的憑證、部署、來源與 Vault。重開瀏覽器或保留卷重建後，原綁定仍須有效。交付包含綁定檢查頁、建置入口、制品清冊及可與既有 Handler 組合的唯讀 Gateway 路由。[使用與整合指引](../../../clients/chrome-plugin/README.md)

| 2026-12-10 本機環境 | 正式輪 | 獨立複驗輪 |
| --- | --- | --- |
| 執行識別 | `6e61eb17e20f` | `c4c8dd93b987` |
| 瀏覽器、後端 | Windows Google Chrome 158.0.8127.108、Rancher Desktop WSL Distribution / Docker 29.1.3 | 相同版本，重新產生 CA、專案、卷與設定檔 |
| 甲／乙 HTTPS 回環埠 | 49697／49698 | 49693／49694 |
| 插件版本、實際 ID | 0.7.2，`lgcdnoajciljpkinbhhhgmhlhcmkpkej` | 0.7.2，`fodcgebgclapgahccbjajaehmfgmleld` |
| 每輪兩次建置的 ZIP SHA-256 | `63dfbcd034c13cf0bafc707753dc155b5e941a26641b7027661497bd1df5e239` | `a1dd54ef8eb10c5388de65898fd54295952aafae6637329eb92a4dd42840f7c3` |

**受測 Chrome 設定。** 測試僅將該輪兩個公開 CA 放入獨立使用者資料目錄的 Chrome 信任儲存區。Chrome 158 在原廠預設下不提供插件所需的連線憑證資訊，頁面安全停止。正向案例在此目錄啟用唯讀功能 `WebRequestSecurityInfo`，保留瀏覽器正常 TLS 驗證並停用外部同步。測試用 DevTools 的 `Extensions.loadUnpacked` 載入真正的未封裝目錄，透過實際擴充頁按鈕操作。此輪為自動化，不含人工載入見證或 Mac 實測。

## AC01｜建置、載入與真實 Gateway 連線

> 從空目錄產生可由 Chrome「載入未封裝項目」載入的套件。記錄 Chrome 版本、套件 ID、版本、權限及摘要。由可信安裝輸出核對 HTTPS 回環入口、CA 指紋、部署、來源及 Vault 識別和協議版本，並完成對真實 Gateway 的連線。制品及公開描述的私鑰、密碼與長效授權數為 0。

**實測結果　通過。** 兩輪各載入一個全新套件，從插件頁收到真實 Gateway 的回應。安裝程式先核對安裝記錄與執行中後端的綁定，再以只含該部署 CA 的 TLS 信任資料驗證 HTTPS 對端、IP、有效期及葉憑證。正式輪釘選的 CA 為 `f1f12082…36ca34`；Chrome 原生 TLS 事件實際提供 1 張憑證，葉憑證 `ddf49fa5…4013ec` 與安裝時相符。另核對入口、CA、部署、來源、Vault、協議六欄的承諾值 `5f58df78…0f58bb`。首次核對成功後才保存此綁定。兩輪的私密材料清點均為 0。公開描述僅含七個有型別限制的公開欄位，套件共五檔，由三個固定 UI 原始檔、manifest 與公開描述構成。逐檔清冊與 ZIP 內容已複核。

**證據。** `pins.a`、`initial.a`、`cases.accepted`、`buildOne`、`sha256LF` 可對回安裝端與 Chrome 各自觀察的值。正式輪的受測 Vault 為 `vault-28ae8cbdea3201a9cdab6f21`。[正式輪](./acceptance.json) · [獨立輪](./independent.json)

## AC02｜錯誤綁定拒絕及原部署恢復

> 用部署甲的已保存綁定，逐案換入乙的部署識別、不同 CA 或不支援的協議。每案顯示失敗，原綁定保留，送出的 Owner／設備證明及建立的新 Vault 均為 0；原綁定恢復後仍可連線。瀏覽器使用正常 TLS 驗證。

| 前置與操作 | 兩輪觀測到的結果 |
| --- | --- |
| 新設定檔最初尚未信任甲的 CA | 正常 TLS 拒絕 `net::ERR_CERT_AUTHORITY_INVALID`。沒有保存綁定。 |
| 匯入兩個公開 CA，保持 Chrome 原廠功能預設 | HTTPS 已可用，擴充頁顯示憑證資訊不足 `certificate-info-unavailable`。沒有保存綁定。 |
| 啟用憑證資訊並保存甲的綁定，維持甲的真實 TLS，使用驗收用後端回傳乙的部署識別 | 頁面顯示 `binding-mismatch`，甲的已存欄位逐一相同。 |
| 在甲的真實 TLS 連線上以驗收用後端回傳未支援的協議 | 頁面顯示 `protocol-unsupported`，甲的綁定維持原值。 |
| 暫停甲 Gateway，於甲的原位址接入乙的真正 Gateway 和另一張已受信 CA 簽發的憑證 | 瀏覽器可正常握手；插件看到不相符的葉憑證並顯示 `certificate-pin-mismatch`。原綁定仍指向甲。 |
| 恢復甲 Gateway 與正常回應 | 原插件、原設定檔均顯示 `verified`，仍是同一份承諾值。 |

**實測結果　通過。** 各輪的三個綁定負例在預期邊界失敗。每案各送 1 筆唯讀 GET，無請求本文，也沒有 Owner／設備證明標頭。各輪的前後部署識別、來源、Vault 與卷相同；甲乙設備連結數均為 0，前後四個登錄計數均為 `[0,0,0,0]`。本輪本來就存在的兩個 Vault 個別保留；拒絕案例新增 Vault 數為 0。錯部署與錯協議的回應替換只掛載在該輪合成後端，正式路由不提供故障切換開關。

**證據。** `cases` 各列的 `displayed`、`observed`、`requests`、`before/after` 及 `networkFailures` 對回 UI、Chrome 請求和本機儲存；`initial/final` 另從後端讀取。[拒絕及恢復回執](./acceptance.json) · [驗收用回應替換](../../../clients/chrome-plugin/tests/fixture.py)

## AC03｜可重建套件、保留卷與最小權限

> 同一固定輸入在兩個新目錄建置，核對檔案清冊與摘要相同。以相同安裝目錄保留卷重建後，原 Chrome 設定檔及套件可重新核對同一 Vault。列出本機應用連線目的地與 manifest 權限，僅授權本輪所需回環來源。

**實測結果　通過。** 各輪比較兩個目錄的 5 個套件檔案與 ZIP，6/6 個 SHA-256 相同。以相同安裝目錄重建後，backend、gateway、receiver 共 3/3 個容器 ID 已更換，來源卷、CA、Vault、插件 ID 與已存綁定保留。Chrome 再次核對成功。用未知 Compose 覆寫嘗試啟用時，工具會停止，既有後端容器 ID 維持不變。

manifest 申請 `storage`、`webRequest` 及 `https://127.0.0.1/*`。Chrome 主機權限涵蓋該主機的埠，套件的內容安全政策與程式將應用連線限制在甲的指定 HTTPS 埠與唯讀路由。正式輪觀察到的應用目的地只有 `https://127.0.0.1:49697`，獨立輪只有 `https://127.0.0.1:49693`。這是插件發出的應用流量觀測。正式及獨立輪結束後，兩個測試專案各自的容器、網路與卷剩餘數均為 0。

**證據。** `buildOne/buildTwo`、`preRecreate/final`、`cases.after-recreate`、`additionalOverlayGuard`、`observedExtensionHttpOrigins`、`testProjectResourcesRemaining`。[正式輪](./acceptance.json) · [獨立輪](./independent.json)

## 複核與適用範圍

從儲存庫根目錄執行。前兩行可離線重算來源指紋、部署承諾、拒絕條件、各次請求及容器重建。加上 `--owner-files` 會實際讀取當次保存在 `.trial/sp07-02/` 的安裝公開 CA、兩個套件目錄與 ZIP 逐檔複算。最後一行在新的隨機 Rancher 專案與 Chrome 設定檔重跑，證據檔名須尚未存在。[複核器](./review.py) · [實際操作及重跑程式](../../../clients/chrome-plugin/tests/acceptance.py)

```powershell
python -B docs/reports/sp07-02/review.py
python -B docs/reports/sp07-02/review.py docs/reports/sp07-02/independent.json --owner-files
python -Bu clients/chrome-plugin/tests/acceptance.py .trial/sp07-02-repeat.json
```

前次試跑時，共用 DevTools 轉送器只轉送回覆而未轉送網路事件，導致請求計數缺證。改用專用觀測器，以上兩輪均從空白環境重跑。這輪證明的本機配置須能取得 Chrome 原生葉憑證資訊。葉憑證輪替、Chrome 版本／政策變更或搬到 macOS，必須重新核對。後續 Mac 安裝包可沿用公開描述、建置規則、插件與驗收程序。需求對應 F02、F03、F05、F22、F28，S01、S04、S05，E02／E03／E04／E10。
