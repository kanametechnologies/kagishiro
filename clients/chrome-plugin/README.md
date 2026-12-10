# Chrome 本機 Vault 部署綁定

要讓本機 Chrome 成為首機，或以新的設定檔加入已有資料的 SP06 Vault，請使用含設備頁的離線套件。安裝者核對首機公鑰；追加設備由舊機核對並交付。兩者都先做下列 CA 與設定檔核對。[設備註冊與配對操作](../../core/infra/local/chrome-devices/README.md)

本輪有三個可單獨試用的操作入口。各指引從帶有 SP07-04 設備功能的本機部署開始，使用該卡的後端配置和插件套件。已註冊的 Chrome 要保留專用設定檔及未封裝插件的絕對路徑。

| 想做的事 | 入口與指引 |
| --- | --- |
| 用 Master Password 登入管理後臺，查看已授權設備 | 打開安裝器輸出的管理網址，在可信插件分頁確認後返回原頁。[管理登入指引](../../core/infra/local/management-web/README.md) |
| 新增、修改或重新讀取登入項目與安全筆記 | 從插件設備頁打開「登入項目與安全筆記」。[編輯器指引](../../core/infra/local/chrome-items/README.md) |
| 以檔案建立文件、換檔或讀回附件版本 | 從插件設備頁打開「文件與附件」。[文件與還原指引](../../core/infra/local/chrome-files/README.md) |

下列步驟是 SP07-02 的部署綁定基礎。Owner 從自己的 Rancher 專案取得公開描述，Chrome 核對當前 Gateway 後才保存綁定。核對頁只列出公開資訊。[Story 與 AC](../../docs/stories/sprint-07/sp07-02.md)

## 從已安裝的常駐 stack 建置

先依 SP06 指引安裝、啟動單一專案，並保留當時的安裝資料夾。下例指令從儲存庫根目錄執行。把 `$install` 改為該專案所在位置，`$public` 指向一個尚未存在的檔案，`$build` 指向空目錄。[SP06 安裝指引](../../core/infra/local/persistent-stack/README.md)

```powershell
$install = '.trial/my-persistent-vault'
$public = '.trial/my-persistent-public.json'
$build = '.trial/my-chrome-build'
python -B clients/chrome-plugin/build.py enable $install $public
python -B clients/chrome-plugin/build.py build $public $build
```

`enable` 會核對執行中的 Compose 指紋，將唯讀路由加到 SP06 基線專案並保留卷。已經整合該路由的自訂專案可用 `prepare` 替代 `enable`，只讀取受信本機安裝輸出及驗證 Gateway。兩者都透過安裝端核對部署、來源、Vault 和 CA，並在只信任該 CA 的 TLS 連線核對伺服器 IP、有效期及葉憑證，再寫入公開描述。後續 `build` 可從同一份公開描述離線重建套件。版本檔、資料夾及 ZIP 的摘要清冊為 `checksums.json`。

## 在獨立 Chrome 設定檔核對

1. 對照自己的安裝輸出，核對公開描述中的 `caSha256`。在專用測試設定檔打開 `chrome://certificate-manager/localcerts` 的使用者信任憑證入口，匯入該次安裝的公開 CA。可在安裝資料夾的 `deployment.json` 讀取 `caPem` 欄位。私鑰、設備檔及短效授權都不需提供給建置器或 Chrome 憑證管理器。
2. 本輪 Chrome 158 的擴充套件唯讀憑證資訊功能預設關閉。在專用設定檔開啟 `chrome://flags/#web-request-security-info`，啟用該項後重新啟動 Chrome。此設定讓插件取得已驗證連線的實際憑證指紋。瀏覽器的正常 TLS 驗證維持啟用。缺少此能力時頁面會停止，不能確認綁定。此旗標應使用獨立的 Chrome 使用者資料目錄，以免影響其他個人設定檔。
3. 在 `chrome://extensions` 啟用開發人員模式、選「載入未封裝項目」，指定 `$build/chromium`。點選工具列的 Kagishiro 圖示，或開啟其擴充套件選項頁，按「核對部署」。成功後顯示「部署與憑證均已核對」，公開綁定保存在此插件的本機儲存。
4. 同一安裝資料夾保留卷重建使用下列命令。它會保留本卡的後端路由、核對卷與部署身分。若既有專案已疊加其他功能的 Compose 覆寫，需沿用該組完整配置。後端回應須仍對應同一個 Vault。

```powershell
python -B clients/chrome-plugin/build.py recreate $install
```

**憑證與角色的邊界。** 正常 TLS 的第一層核對信任及 IP。插件再按當次自發請求的完整 URL 與唯一識別，從 Chrome 的 `webRequest` 取得對端葉憑證指紋，與安裝端已核對的 `leafSha256` 比對。最後核對回應協議及涵蓋入口、CA、部署、來源、Vault 的 SHA-256 承諾值。Chrome 可能只提供葉憑證，本卡不假設擴充頁看得到根憑證。證書輪替後須由 Owner 從可信安裝端重新核對描述及套件，並明確選用新的綁定。現行版遇到已存的不同綁定會保留原值，供 Owner 查核；換用乾淨專用設定檔會取得新的插件狀態。

SP07-02 基礎套件申請 `storage`、`webRequest` 與 HTTPS 回環主機權限。Chrome 的主機權限以主機為範圍，實際 `connect-src` 固定到該部署的埠。核對頁向該端點的 `GET /.well-known/kagishiro-binding` 發出帶一次性識別的無憑證請求，只處理自己發起的請求，並禁止重新導向。管理登入套件另有指定管理頁與可信插件間的分頁通訊；災備讀者的套件另釘選本機授權服務端點。各卡的啟用指引列出其配置。

## 接入已有其他後端功能的專案

自訂啟動器將 `core/infra/local/chrome-binding` 和原有模組唯讀掛載到既有後端，在現有 Handler 前組合 `BindingRoute`，例如 `class Handler(BindingRoute, ExistingHandler): pass`，保留既有 Application、啟停機制與全部 Compose 覆寫。綁定路由使用同一個 `app.tx_lock`、准入檢查及 `app.admin("binding", {})`，僅輸出協議和部署描述承諾。未比對到本路徑的方法回到既有 Handler。若其他路由已有自訂 `do_GET`，整合時須確認其餘 GET 請求仍走原有行為。`enable` 遇到未知 Compose 指紋會在替換既有服務前停止。[後端接點](../../core/infra/local/chrome-binding/handler.py)

Mac 可沿用公開描述、建置器、擴充頁和上述比對步驟。Mac 版 Chrome 的憑證信任、可用功能、套件載入及保留同一插件身分，須在未來的一鍵安裝包實機驗收。Windows 本機設定檔中的信任資料不隨制品散布。
