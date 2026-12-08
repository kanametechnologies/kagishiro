# SP06-01　從空白 Rancher 安裝、停止及重建同一個 Vault

**Owner 已接受本報告。** 以下為首波驗收時的配置與實測證據。

**Story 內容**　作為單一 Owner，我要用一個有版本的本機安裝入口啟停後端，保留我的部署、資料和設備授權。交付 Compose 配置、操作指引及可走正常 Gateway 的免插件測試客戶端。

**驗收範圍**　3 SP。對應 F02–F06、F09、F20、F28，S01、S05–S07，B3–B6，E02／E03／E06／E09。使用本機 Rancher 的合成 Owner、空白專案、獨立卷、個別程序執行的免插件 CLI。用交付的公開 HTTPS 路徑登錄合法設備，逐次驗證短效本機測試登入碼與設備簽章。第二台設備以先前已配對的合成公鑰及目錄列作為測試前置。該設備的讀取、撤銷及拒絕都是本輪實際經 Gateway 的結果。[Story 卡](../../stories/sprint-06/sp06-01.md) · [安裝與重跑說明](../../../core/infra/local/persistent-stack/README.md)

**操作者與方法**　SP06-01 sub-agent 執行共享 Rancher 上的獨立專案，本機驗收器依 AC 比對後才寫出證據。整份報告使用測試設備的公開指紋。欄位預期值在寫入前獨立雜湊，讀回時在客戶端解密後再次雜湊。

## AC01　通過

> 由核對過摘要的配置及映像在空白專案安裝。列出部署 ID、Vault ID、入口、版本及各服務健康狀態。只有核准入口監聽回環位址，主庫與管理介面沒有對外發布。輸出可供 02 綁定真實來源。

**實測結果**　2026-12-08 20:47–20:48（新加坡），Windows 11 build 26100、Rancher Desktop Moby 29.1.3、Compose 5.0.1。在新專案安裝前核對 31 個輸入及映像。安裝後 Owner、Vault、首機及授權消耗筆數各為 0。backend、gateway、receiver 全數 healthy。只有 gateway 的 `8443/tcp` 發布至 `127.0.0.1:25463`。主庫存於 backend 的卷，部署管理 socket 在容器內，backend 和 receiver 對外發布埠數都是 0。綁定輸出採自實際容器和主庫。

| 驗收資料 | 共享引擎上的獨立專案 |
| --- | --- |
| 配置版本、清冊 SHA-256 | `kagishiro-persistent-v1`，`747f5fd6a2723aa332c6c6bb806b6998e4f365dd12e882be871c7a248107eebe` |
| 固定映像 ID | `sha256:ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b` |
| 部署 ID／Vault ID | `local-411bde740307a02d801c7d15`／`vault-6e4aa1faa999b1412d4b0b4f` |
| SP06-02 可用的來源 | `kg-sp0601-2dfc6d8ad7_vault` 的 `enrollment.sqlite`，來源 ID `54c5607659dd28ac61a0e82914a2e768` |
| Gateway 公開 CA SHA-256 | `45955a6ce2a602dd518db90897aec71b4a919d25100b7617f73b2effe67977f6` |

**證據**　`initial`、`initialCounts`、`initial.topology` 含實際部署、來源、各容器的映像、回環埠及卷。另在安裝材料的副本只改一行 Compose，安裝器在接觸引擎前拒絕並點名該檔。E02、E06、E09。[完整觀測紀錄](local-acceptance.json) · [摘要正反例](package-verification.json) · [配置及程式摘要](../../../core/infra/local/persistent-stack/SHA256SUMS)

## AC02　通過

> 以免插件客戶端持測試設備授權經 Gateway 新增及修改同一筆 item，記下 ID、回執與 v2 四欄預期摘要。關閉客戶端與安裝終端後仍可重新連線。停機保留卷、啟動兩次、重建容器後，部署 ID、信任材料、設備登錄及 v2 均可核對，沒有第二個庫。在獨立測試環境重啟 Rancher 引擎，確認應常駐的服務依配置自動恢復。記錄啟動順序及可讀時間。

**實測結果**　安裝命令退出後，驗收器分別啟動首機登錄、兩次寫入及讀取 CLI，各程序完成即退出。第 1、2 版同為 `2174375d-8cf3-4c44-be4f-67b874febc84`，各有一張伺服器回執。另一個讀取程序解密取得 v2。第一次 `up` 復用原容器，第二次 `up` 維持相同 ID 和啟動時間。重建才使 backend、gateway、receiver 三個 ID 全數變更，掛載卷完全一致。部署 ID、CA、首機指紋、來源 ID、唯一 Vault 和登錄回執重建前後相同。Owner 的登錄四項計數維持 `[1,1,1,1]`。

| 回執 | 操作 ID | 密文 SHA-256 |
| --- | --- | --- |
| v1 新增 | `321e65fb-9ff2-41a6-bbb8-02bdc41fd993` | `b6c9e61fdb058d65ad01009decf40dfa01cff496ff4bfcfb8cfe18eea6e3b4b2` |
| v2 修改 | `e2c3357c-bb47-451e-822e-38f9c0bb70f8` | `eec32dc610073779948f341248711e2f160694321788b5bb3e5f8f370f832282` |

| v2 欄位 | 測試器事先記下的 SHA-256，另啟客戶端及重建後各比對一次 |
| --- | --- |
| 標題 | `0e33c9c0a5839279e09941d7e6bcd3f258594feb2d83aac0e59a497236f98809` |
| 帳號 | `86617f410cdc0d3c3bb668ee83b79eb31f110736bffa4722d1e66710020e76ff` |
| 密碼 | `57a631aa7faa05bb1b96f86e713f1c93a240e8cef11f441576f34ff10685e30b` |
| 網站 | `9485841beaac19541bad614ff0ddfae0ede223f7fe1ef7c122926a0d2e622c1d` |

**證據**　`receipts`、`expectedFieldsSha256`、`independentClientRead`、`resumed`、`repeatedUp`、`recreated`、`afterRecreateRead`、`registeredBefore/After`。E02、E03、E09。共享引擎的這一輪只啟停本卡專案。[本機行程、重建與回執](local-acceptance.json)

**獨立引擎實測**　另一位操作者從本機 Rancher Desktop 隨附的 WSL 系統映像啟動專用 Moby 29.1.3。以新部署 `local-c85fd7866aea31ea4bd7fcaa`、另一組設備與獨立卷從空白重跑整張卡。確認專用引擎只有本卡三個容器後，停止該 dockerd，再以同一資料根目錄啟動。PID 由 807 變成 9781。共享引擎保持上線。專用引擎自動依 `unless-stopped` 恢復，觀察期間未執行 Compose 啟動命令。

| 2026-12-08 新加坡時間 | 專用引擎觀測 |
| --- | --- |
| 20:54:12.473 | 驗收程序連不到專用引擎。 |
| 20:54:43.512／43.754／43.929 | backend、receiver、gateway 依序重新啟動。三個容器 ID 與卷名各自與該輪上一次快照相同，`StartedAt` 均已更新。 |
| 20:54:55.971 | 三者均 healthy。原設備以新的登入會話成功解密 item `a22a1e2c-6419-472e-8eaa-6f3f28c6b937` 的 v2，四個預期摘要全部相符。首次觀測引擎回線至此為 **10.109 秒**。首次觀測離線至此為 **43.498 秒**。 |

此計時來自驗收器輪詢到的引擎狀態與成功的客戶端讀取，是單次實測。控制紀錄的 `observedOnline` 是操作者稍後再確認引擎的時間，回線到可讀秒數取自驗收器的單調時鐘。E02、E03、E09。[專用引擎重啟、讀回及前後比對](engine-restart.json) · [獨立引擎、PID 與操作紀錄](engine-control.json)

## AC03　通過

> 在同一組專案參數指定錯誤卷或不同 Vault 時，啟用檢查明示不相符並停止。缺設備證明或使用已撤銷設備的讀寫遭拒，重啟後仍受拒。合法設備可讀。留存啟動前後容器 ID、卷、公開指紋及正反回執。

**實測結果**　保持專案、入口及安裝身分，用不同 Vault 重啟得到 `installation or vault binding mismatch`。改用同專案的 inbox 卷得到 `source volume role mismatch`。兩次拒絕時 gateway 都維持停止。恢復正確參數啟動成功。容器 ID 短碼從 backend `35c50ec602ee`、gateway `af2ebc3d7b52`、receiver `abd893c04f84` 變為 `ba1f3908756f`、`2312c9618b03`、`7066a30fd8f5`。完整 ID、前後卷名及公開指紋均可查證。

| 同一 item 的操作 | 撤銷生效後、重建之前 | 重建之後 |
| --- | --- | --- |
| 合法 A 的 session，省略設備證明 GET／PUT | 403／403，均為 `missing-device-proof` | 403／403，同一原因 |
| 已授權 B → A 簽章撤銷 → B 持舊 session GET／PUT | 撤銷前 GET 200。撤銷後 403／403，均為 `device-revoked` | 403／403，舊權杖為 `invalid-signed-token` |
| B 重新取得身分憑證並簽署新 session 請求 | 403 `device-revoked` | 403 `device-revoked`，確認持久撤銷仍生效 |
| A 持有效設備證明 GET | v2 四欄全部符合 | v2 四欄及密文摘要全部符合 |

撤銷事件為 `59752097-e3df-4012-9af0-637f7a016aa3`，序號 1、簽署設備與目標設備見 `revocation.receipt`。非法讀取回覆均無密文。E02、E03、E06、E09。[啟用拒絕、設備回執與容器掛載](local-acceptance.json)

專用引擎實際重啟後，缺證明的 GET／PUT 均回 403 `missing-device-proof`。已撤銷設備的舊權杖 GET／PUT 也都回 403。該設備用新身分憑證及簽章開 session，仍回 403 `device-revoked`。同一輪合法設備已成功讀回 v2。[引擎重啟後的正反回執](engine-restart.json)

## 審閱與保存

這是本機測試後端及免插件 CLI。Owner 短碼／MFA 使用本機測試身分服務。CLI 使用 Master Password 保護設備設定檔，瀏覽器擴充套件、實體設備開機與喚醒另有驗收範圍。共享引擎的正式測試部署停在 `.trial/sp06-01/acceptance-02/installation`，保留合成來源卷供稽核。測試器產生的 Master Password 未落盤。重新執行驗收或依操作指引另建空白部署，即可使用自己的測試密碼讀寫。可公開的 JSON 僅收錄識別、回執、健康狀態及摘要。
