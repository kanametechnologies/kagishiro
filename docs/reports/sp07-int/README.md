# SP07-INT　本機 Rancher 與 Chrome 整合驗收報告

**AC01–AC04 本機技術驗收通過。Owner 已接受本報告，Sprint 07 結案。** 2026-12-10 在一個新 Rancher 專案 `kg-sp07int-d927e76e9376`，使用兩個全新 Chrome 專用設定檔、各自的設備金鑰及同一個 Vault。四次寫入均能從停用來源後匯出的異構備份還原。macOS 實機與 BFCache 命中繼續列待驗。

**這張 story 在做什麼。** 單一 Owner 從空白部署設定首機，由管理後臺發起登入，再用甲的插件核對並批准第二台設備。兩個插件共用一個 Vault，保留卷重建後可以繼續讀取。最後讓來源整組停機，驗證仍獲授權的甲可憑原 Master Password 在可信端還原指定版本。這是 5 SP 的 Integration Story。驗收以實際 Chrome 自動操作完成。[原始 Story Card](../../stories/sprint-07/sp07-int.md) · [從安裝到還原的操作指引](../../../core/infra/local/chrome-stack/README.md)

## AC01　空白部署、管理登入與設備授權

> 從空白卷離線啟動指定 stack 與備份，依指引正常授權甲，從管理後臺發起 Master Password 登入。以正常雙通道和甲的批准授權乙。核對安裝、管理畫面、兩個插件、主庫與備份的部署／來源／Vault 綁定，列兩台設備指紋與同一設備目錄。附空白狀態、插件版本與制品摘要、截圖及管理回執。

**通過。** 來源與備份兩個專案起始均為 0 個容器、0 個卷、0 個網路，主庫沒有 Vault、設備或版本。甲憑與公鑰指紋綁定的一次性授權建立 Vault。在 `/manage/` 發起登入，於已核對部署的插件輸入 Master Password 及本機 Owner／MFA 碼，原管理頁先顯示甲。乙再經本機簡訊、Email 各自驗證、兩端核對同一組碼、甲批准及加密交付。第二次管理登入讀到兩筆 active，與設備目錄逐筆相同。兩台設備的簽署與收件私鑰均標示不可匯出。

部署 `local-cb6947741dbdb2370c47fab8`，來源 `af429601b10bc0594878f19d5a9b5d57`，Vault `vault-57e553bce97437a33760e53c`。安裝公鑰描述、兩個插件的本機釘選及管理 API 的識別相符。備份角色在首機已註冊且尚無 item 時確認相同來源與 Vault、cut = 0。管理頁顯示 Owner、部署及 Vault；來源識別由管理 API 回執核對。

| 設定檔 | 設備簽署指紋 | 配對收件指紋 |
| --- | --- | --- |
| 甲 | `FG4Je4IUsPlVp4sqlXn0zNI0vM2qHgXD2C_VCq_UMRM` | `Di0-b2DoDw7eUWJzPZr_oZWzWr5QHB7B7xACYW_dvEA` |
| 乙 | `cKzMrOz73WB_B86hg8o4tvQ5W37nes0nNrTJ7d2Fovo` | `td7K1ThsZvqBNQG6mJG8sBA4p4YyN_OSS2lW-mmkEHw` |

**證據。** [正式輪回執](./evidence/acceptance.json) 的 `empty`、`installation`、`AC01`；含首機回執、配對請求／批准事件、兩個公鑰與目錄、TLS 憑證摘要。插件 `0.7.4`，首次上線套件 SHA-256 為 `6ab64c67975dee0d1e3254d8fa826bfe2ccc2131e89da94841d02f7c7038061a`。[管理畫面截圖](./evidence/management.png) · [本機公開制品包](./evidence/public-artifacts.zip)

## AC02　兩端讀寫與保留卷重建

> 甲在插件新增合成登入 item v1，乙改為 v2，甲關閉詳情後重新拉取；在同一 Vault 另做文件與附件 v1、v2。結束 Chrome 並保留卷重建容器，重新登入後展開同一 ID 的 v2，核對完整欄位與附件摘要。附重建前後容器 ID、卷識別、線上讀取回執及獨立答案。

**通過。** 甲建立登入 v1，乙在同一 ID `6848ab47-c948-48d2-96cf-6b5753979643` 更新 v2。甲關閉詳情並重新拉取；兩次 Chrome 程序結束、五個來源容器重建後，以原設定檔重新登入，再拉取同一 ID 的 v2。兩次明確觀測到 `GET /items/{id}/record`。標題、使用者名稱、密碼、網站、備註及自訂欄位全部比對一致，顯示密碼時再次驗密。

文件 ID `9956fb4f-86e0-4ae3-8b98-cdd165180a99` 的兩次提交使用同名、不同內容的附件。重建後讀回 v2 的標題、檔名、長度與下載檔 SHA-256 均符合事前答案。五個容器全部換新，逐一核對的具名卷保持相同，包含主庫 `kg-sp07int-d927e76e9376_vault` 與獨立設備目錄 `kg-sp07int-d927e76e9376_registry`。

| 來源服務 | 重建前容器 ID（前 12 碼） | 重建後容器 ID（前 12 碼） |
| --- | --- | --- |
| backend | `fd5b5d82592f` | `69d979b8dcfb` |
| email | `59dcbc08364d` | `b63de5dc8f48` |
| gateway | `dfc0d4534ed9` | `58cf251b5543` |
| receiver | `836212bd4d21` | `1972547c0766` |
| sms | `4dfff3233a75` | `03cc34287a74` |

**證據。** [獨立答案](./evidence/expected.json) 在部署前生成。[正式輪回執](./evidence/acceptance.json) 的 `AC02` 包含兩筆登入與兩筆文件寫入、來源事件、重新拉取的路徑、欄位摘要、下載摘要、重建前後完整容器 ID 與逐服務掛載。

## AC03　拒絕舊權限、隔離主庫及四版還原

> 來源在線時分別試錯誤管理密碼、未登入查管理資料，以及撤銷乙後用乙的原會話讀、寫、續期，均被拒絕且無額外版本。確認本輪四版均備妥，再隔離來源並查證使用中主庫掛載為 0。由仍獲授權的甲在可信端完成獨立讀取授權，從異構備份實際還原登入 v1／v2 與文件 v1／v2，四筆原操作、欄位及兩個附件的內容摘要全部相符。

**通過。** 來源在線時，錯誤 Master Password 的管理頁未取得設備資料，直接查管理 API 回應 403。另一個未登入管理的分頁查詢亦回應 403。乙原會話先成功讀到登入 v2。甲經正式 Portal 登入、準備與設備簽署確認端點完成撤銷，事件 `ff012c31-30be-44f9-84bf-77e4b08b831f`。測試驅動在 Chrome 呼叫這些端點。該事件後，以乙原存取與續期憑證分別讀、寫、續期，三項均回應 403，來源仍恰有四筆，操作 ID 與密文摘要均未變動。

備份讀者先驗出 cut = 4，讀過 4 筆項目密文、4 筆金鑰封套引用與 2 個附件物件。甲在來源在線時釘選檢查點。停止來源五個容器與掛載主庫的備份程序，確認主庫使用中掛載數為 **0**，才由備份 reader 匯出，再由甲插件逐版申請讀取、下載兩份登入 JSON 與兩個附件。讀取前後主庫使用中掛載數均為 **0**。登入 JSON 在可信端解析後與原始欄位、自訂資料完全相同；附件原檔與從備份還原並下載的檔案逐位元組相同。

| 備份序號 | 寫入者／項目 | 版本 | 原提交操作 ID | 實際還原內容 |
| ---: | --- | --- | --- | --- |
| 1 | 甲／登入 | v1 | `c60d4b92-7dcd-4c56-9b97-3d084ccb052f` | 326 bytes，SHA-256 `22a1e5798694378c`… |
| 2 | 乙／登入 | v2 | `8c53d1ad-4757-4cb7-9467-944dcaa9adeb` | 326 bytes，SHA-256 `5c7f0aa20c33e2d4`… |
| 3 | 甲／文件 | v1 | `51acc910-7b01-4927-8f9d-f7484b5a00df` | 1967 bytes，SHA-256 `99483a1c917cc964`… |
| 4 | 甲／文件 | v2 | `bdf81d7e-3225-4695-981c-1eba9b4a4688` | 3934 bytes，SHA-256 `1a4b13ba1f4aec74`… |

**證據。** [正式輪回執](./evidence/acceptance.json) 的 `AC03` 包含 403、撤銷回執、四筆來源事件、備份清單、隔離後的匯出清冊及下載記錄。四次固定版本授權各有新的挑戰，離線重驗 4 個設備簽章、12 個讀者端簽章，以及 1 個備份基線與 4 個版本清單簽章。兩份同名合成附件的原檔與還原檔可自行解壓比較。[獨立答案](./evidence/expected.json) · [本機公開制品包](./evidence/public-artifacts.zip)

## AC04　本機制品、重驗與 Mac 交接

> 從審閱者可取得的本機制品清冊重算摘要，列出管理入口、載入插件及重啟／還原指引，與實測的 OS、引擎、映像架構、Chrome 版本、權限和依賴。核對整輪 Kagishiro 只使用本機服務，按 01–07 及本卡 AC 逐項連結實際證據，標出可移植產物與需在 Owner Mac 另驗的項目。

**通過。** Windows-11-10.0.26100-SP0／AMD64，Rancher Desktop WSL Distribution 29.1.3，Compose 5.0.1，Chrome/158.0.8127.108，Python 3.12.10，Node v22.6.0。執行映像 `sha256:ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b linux/amd64`。本輪測試管理入口為 `https://127.0.0.1:55652/manage/`，測試專案已收尾。新部署使用本機安裝器輸出的網址及公開綁定。

兩個受測服務來源為 `https://127.0.0.1:55652`（Chrome 觀測 161 筆 HTTP 請求）、`http://127.0.0.1:32778`（Chrome 觀測 13 筆 HTTP 請求）。來源對宿主僅發布回環 Gateway，四個備份角色均為 `network_mode: none`。本機簡訊與 Email 使用分開的 Unix socket。Chrome 測試在專用設定檔停用同步與背景網路，限制名稱解析到本機。這些計數覆蓋所觀測的 Kagishiro 分頁請求，獨立讀者另留逐次 HTTP 回執。檔案選取觀測模式為 `native-directory`。

套件權限為 `storage`、`webRequest`。線上用途連至固定的回環 HTTPS Gateway；災備套件增加回環 HTTP 讀者，CSP 固定其埠。自動化以 Chrome DevTools 私有通道操作真實分頁。需在專用 Chrome 設定檔信任本次 CA、啟用 `WebRequestSecurityInfo` 並允許載入未封裝插件。本機操作者需可操作 Rancher、建立測試卷及選檔／下載。離線證據複核需 Python 與 cryptography。

**證據。** [本機公開制品包](./evidence/public-artifacts.zip) SHA-256 為 `f106769bc85704e8ad243c60fa7ff4665cdfb8dadc4bf9e0ac690be31f94f34f`，內有原線上與災備套件、公開管理綁定、Linux/amd64 配對工具和合成附件。`AC04.members` 列各制品摘要。[兩套插件逐檔清冊](./evidence/chrome-inventory.json) · [來源檔清冊](./evidence/source-inventory.json) · [離線複核程式](../../../tools/sprint07-local/review.py) · [操作及重跑指引](../../../core/infra/local/chrome-stack/README.md)

### 單卡證據如何接到本輪

| 已接受的單卡及其原始證據 | 本輪重新驗證的位置 |
| --- | --- |
| [01 管理身分、挑戰與會話](../sp07-01/acceptance.json) | AC01 管理登入、AC03 拒絕；本次修正後另測 60 秒挑戰及 900 秒會話邊界。 |
| [02 部署與 Chrome 綁定](../sp07-02/acceptance.json) | AC01 兩台分別釘選；AC02 重建後再次核對。 |
| [03 加密項目格式](../sp07-03/acceptance.json) | AC02 登入及自訂欄位的往返；AC03 原固定版本 JSON。 |
| [04 首機及第二台設備](../sp07-04/acceptance.json) | AC01 真實首機、雙通道與甲批准，AC03 撤銷乙。 |
| [05 管理後臺](../sp07-05/acceptance.json) | AC01 對照可見目錄與 API；AC03 錯誤密碼與匿名拒絕。 |
| [06 Chrome item 編輯器](../sp07-06/chrome-items.json) | AC02 甲新增、乙修改、甲線上重讀與重建後重讀。 |
| [07 文件與附件](../sp07-07/run.json) | AC02 線上文件 v2；AC03 兩個版本隔離下載、核對原檔。 |

**整合修正。** 單卡組合後，管理登入時鐘覆寫了配對服務用來辨識本次啟動的值，曾使乙在傳送雙通道前遭拒。兩者現分開保存。另將管理、設備、item 與附件路由合在同一個保留卷後端，讓備份讀者也能還原無附件的登入項目。較早一輪已取得四版還原回執，但所用 Chrome 觀測器未轉送災備頁的網路事件。本報告四條 AC 與流量統計均取自上述同一個新部署。修正後獨立回歸測得挑戰第 60 秒拒絕、會話第 899 秒允許且第 900 秒拒絕。[管理時限回歸回執](./management-clock-regression.json)

**可沿用與待驗。** Mac 打包可沿用 Compose 配置、部署綁定、管理登入與設備協議、插件來源、逐版備份格式、合成向量與核對步驟。macOS 實機仍須驗 CPU 架構對應映像與配對程式、CA 信任、套件載入、設定檔保留、選檔下載與 Owner 操作。Chrome 返回頁面時實際命中 BFCache 也繼續列待驗。本輪災備保留獨立設備目錄、讀者授權程序與甲的原設定檔，驗收範圍為來源停用。

