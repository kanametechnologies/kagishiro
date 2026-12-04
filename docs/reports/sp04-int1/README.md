# SP04-INT1 驗收報告｜本機 Rancher Vault 試用版

**5 SP · Owner 已於 2026-12-05 接受本報告，AC01 的獨立人工見證保留待驗。** Chrome 與 Firefox 擴充頁皆從空白部署完成首機註冊、新增 v1、修改 v2。完全關閉瀏覽器、重建容器後，原設備仍能用原 Master Password 讀回同一 ID 和四個欄位。免插件網頁以兩個獨立專案完成相同的主庫持久性驗證。AC02、AC03 技術通過。AC01 的功能與跨層取證通過，另一位驗收者親手操作的見證仍待補。[原 Story Card](../../stories/sprint-04/sp04-int1.md) · [逐操作核對索引](./operation-index.json)

**這張 Story 在做什麼**　把 Owner 已接受的本機部署、密文 API、可信瀏覽器編輯頁接成一條可試用的路徑。Portal 驗證本機測試身分與 MFA，Owner 將擴充頁顯示的設備指紋交給 Portal 核對。擴充頁用自己的設備私鑰完成註冊及 DPoP，並在客戶端解鎖及加解密。入口只公布在主機回環位址，後端把密文與版本放在同一個 SQLite 資料卷。免插件網頁使用獨立測試卷和網頁會話，可直接試用 Master Password 與 item 詳情。

**交付物**　離線 ZIP 內含同一份本機映像、Compose、兩款可安裝套件、逐檔 SHA-256、試用指引及可重跑驗收器。ZIP 共 19,756,242 bytes，SHA-256 為 `efd0d6bfa02cac8e575105a227e81549c8c3ef6a3cc9406af155225be937d3ea`。[離線試用包](./kagishiro-local-trial.zip) · [操作指引](../../../tools/sprint04-trial/TRIAL.md)

## AC01｜首次登入、新增、修改與拉取

> 另一位驗收者照指引在 Rancher Desktop 啟動 stack，於 Portal 用測試 Owner 登入及完成本地 MFA，從可信擴充頁用 Master Password 開庫。Chrome、Firefox 分別手動新增一筆當場選定的帳密，保存 v1，再修改成 v2 並拉取。以操作代號核對瀏覽器、核准入口、後端提交、持久資料卷與解密結果，兩次拉取均符合當次獨立預期值。

**技術流程通過，獨立人工見證待驗。** 真實瀏覽器經自動化填寫可見 Portal 表單、點擊擴充頁按鈕，分別使用新設定檔與空白專案。初始 Owner／設備／Vault 等四項計數均為零。輸入錯誤 MFA 遭拒，正確的本機 Owner 與 MFA 碼核對設備指紋後發出短效連線碼。登入項目的四個欄位由驗收器當場產生，在送到編輯器之前獨立計算預期摘要。每次「重新拉取」都等到新的 GET 200 和解密完成才比對畫面，兩款瀏覽器 v1 和 v2 各四欄全數相符。

| 瀏覽器／實測 item ID | v1 寫入／拉取操作 | v2 寫入／拉取操作 | v1／v2 密文 SHA-256 前 12 碼 |
| --- | --- | --- | --- |
| Chrome 158.0.8127.89 · `e16178f4-475d-43eb-a479-3b587073fd2c` | `e3baf5f8`／`4e573d2c` | `67a156bb`／`88afa3e5` | `b243d645b0b6`／`fd2b2664ea74` |
| Firefox 160.0 · `f0f7195f-9d2a-4354-bc08-01d93c1945ac` | `74bef937`／`b0b013cb` | `0392ecb2`／`1ab64cdd` | `32c1d24c683f`／`b9327cb364e9` |

**證據。** 表內操作號為前八碼。以完整操作號串接 `browserTraffic.events[].op`、`before.events` 的 gateway 與 item-store 收件、`before.receipts` 和 `before.rows` 的同一版本；`views[].fieldsSha256` 可與 `expectedFieldsSha256` 直接比較。獨立人工見證仍需記錄驗收者、日期、現場自選的兩筆 item ID、v1/v2 回執及拉取結果。欄位明文無需進入報告。[Chrome 實錄](./chrome.json) · [Firefox 實錄](./firefox.json) · [操作指引](../../../tools/sprint04-trial/TRIAL.md)

## AC02｜重建後的原設備與存取拒絕

> 每款瀏覽器關閉後，保留資料卷重建後端容器。以原設定檔、原設備登入，錯誤主密碼交付零明文，正確密碼解鎖後從後端取得同一 ID、v2 及修改值。缺有效會話、設備證明或網路准入時，受保護密文收件及成功寫入均為零。恢復各條件後讀回的版本與摘要一致。

**通過。** 原瀏覽器程序正常退出，執行 Compose `down`、`up` 後 gateway 與 backend 都取得新容器 ID。部署 ID、CA、掛載卷名、原設備公鑰指紋與已註冊資料一致。新程序初始為鎖定。錯誤 Master Password 時工作區未開啟、四欄皆空，擴充頁發出的應用請求為零。原密碼解鎖後，兩款瀏覽器均從新容器讀回 AC01 的同一 ID、v2、修改值和摘要。

| 主案例 | Backend 容器重建前 → 後（前 12 碼） | 重建後首次 GET | 原卷及讀回 v2 |
| --- | --- | --- | --- |
| Chrome | `bffbe1c93e50` → `996f1a31a415` | `f2cfb0b6` · 200 | `kg-int1-87d872ba21720ab3_vault` · `fd2b2664ea74` |
| Firefox | `0bd6a5b1d851` → `df7acdb8a9f1` | `920e3b0a` · 200 | `kg-int1-aa2ae6dfb34c67d4_vault` · `b9327cb364e9` |

| 條件（每款各一次 GET、一次 PUT） | 合計結果 | 恢復後 |
| --- | --- | --- |
| 移除會話權杖，保留其他條件 | 4/4 回 403，密文收件 0、成功寫入 0 | 兩款皆讀回 v2 |
| 移除設備持有證明，保留會話 | 4/4 回 403，密文收件 0、成功寫入 0 | 兩款皆讀回 v2 |
| 管理端關閉網路准入，使用原設備和有效會話 | 4/4 回 403，密文收件 0、成功寫入 0 | 開放後兩款皆讀回 v2 |

**證據。** `epochs` 記錄同一卷、容器綁定與健康狀態，`pages` 記錄程序退出和重新啟動，`deviceBefore/After` 記錄同一設備。每對拒絕請求後直接查原 SQLite 確認仍只有 v1、v2，且與重建前的操作號、摘要一致。每次復原後重新解密比對四欄。[Chrome 實錄](./chrome.json) · [Firefox 實錄](./firefox.json) · [完整拒絕原因與操作號](./operation-index.json)

## AC03｜明文邊界、版本衝突與制品

> 以合成標記核對兩輪的應用層請求、Portal／IdP／後端實收欄位、資料卷及日誌，並核對解密金鑰的持有人。Master Password、明文 Vault Key 與項目明文只在可信客戶端處理。實際重演一次同前版衝突，確認 UI 提示與後端唯一勝出版本相符。交付可取得的試用包與逐條報告，所有證據可由操作代號連回三張上游卡。

**本地配置通過。** Chrome、Firefox 主案例各觀測 29 筆擴充頁請求／回覆，包含初次註冊、兩次開庫、讀寫與雙頁競爭。主密碼與合成項目標記命中 0。測試在可信擴充頁觀察 HKDF 匯入，檢查原始材料的 Base64、Base64url 與 hex 表示，請求及回覆命中 0。持久設定檔持有不可匯出的設備私鑰、不可匯出的 Owner HKDF 材料、包裝後的 Vault Key 及 item ID 索引。每次解鎖在瀏覽器記憶體匯入不可匯出的解密材料。服務端測試掃描各輪重建前後的 SQLite 檔和服務日誌，主密碼及項目合成標記亦均為零。這些數字限於本次採樣的路徑及編碼。

| 實收位置 | 本次核對到的輸入／結果 |
| --- | --- |
| Portal 與本機模擬 IdP | Portal 表單收 Owner 碼、MFA 碼及設備指紋。內部登入完成端收身分斷言和 nonce；實際已驗簽 claims 含 `sub`、`amr`、`auth_time`、部署、效期等公開欄位。合成 IdP 在本機程序內簽發。 |
| 核准入口、項目後端、資料卷 | 入口核對會話及設備 DPoP。PUT 進入儲存服務的欄位只有 `operationId`、`expectedVersion`、`ciphertext`。GET 的回覆含密文、ID、版本與摘要。SQLite 的耐久版本、操作號、摘要與瀏覽器收件逐筆一致。 |
| 兩頁同從 v2 修改 | Chrome 由 `470a4788` 寫成 v3，`6e71344f` 收 409。Firefox 由 `5e53f278` 寫成 v3，`0ee83cd8` 收 409。兩個落敗頁面均顯示「儲存失敗：版本衝突，請重新拉取」。再拉取時四欄均與勝方預期一致；每一資料卷恰有 v1、v2、v3 各一列。 |

**證據。** 原始 JSON 的 `before/after.events`、`portal`、`identity`、`markerScan` 與 `browserTraffic` 可交叉核對。制品 SHA-256 與封存檔內清單已逐檔核對。Chrome 套件為 `fb1403e5008810b0b5d1f1fc6f60cb21633611b3b4924e1a6699326471853c77`，Firefox 為 `25af9d70a12072c9b6996a9fcc9d45e1f24d384d2bdc103e3881acb242754ebd`。[操作索引](./operation-index.json) · [核對程式](../../../tools/sprint04-trial/check_evidence.py) · [離線試用包](./kagishiro-local-trial.zip)

## 加驗｜免插件網頁的 Master Password 與詳情

**通過兩輪。** 每輪從空白卷開始，Chrome 以停用所有擴充套件的參數啟動。未登入讀取清單回 401。頁面建立測試庫後新增一筆，保存、重新拉取 v1，從另一分頁以原 Master Password 登入查看並編輯；主頁提交 v2 後，舊分頁的修改遭拒。鎖定會同步至另一分頁；錯誤 Master Password 無法重新開庫。重建容器後重新整理網頁，輸入原密碼、打開詳情、按「顯示」核對修改後密碼。從離線包重跑時，v1 與重建後 v2 同時核對標題、網站、帳號和密碼。

| 執行 | Item ID | 保留卷、建立新容器 | v2 密文 SHA-256 前 12 碼 |
| --- | --- | --- | --- |
| 工作區首跑 | `c473baa9-1041-4543-b9e3-eaf261833a65` | `3cf2b6726342` → `4af71c5811c5` | `10b2ad6a0acc` |
| 離線包重跑 | `2ac014ac-49b5-4168-848e-5cc551e45cfa` | `e7478f0a794d` → `c6e24c2130f0` | `9a7205b9afa5` |

每輪重建前後的 SQLite 比對涵蓋同一 ID、兩筆版本、兩個寫入操作號和完整密文摘要。網頁程式由本機服務提供，使用自己的測試資料庫。測試在新專案執行，原有免插件試用服務另經只讀首頁確認回傳 HTTP 200。[首跑](./web.json) · [離線包重跑](./web-review.json)

## 範圍、上游與重跑

| 對應 | 本輪可追溯的證據 |
| --- | --- |
| SP04-01 本機部署 · F02–F06、B3–B5、E02／E04 | 各輪 `project`、CA、部署 ID、`epochs[].topology`、登入結果、設備指紋。Windows 11，Rancher Desktop 本機 Moby 29.1.3、Compose 5.0.1，只有 `127.0.0.1:18443` 對主機發布。 [上游報告](../sp04-01/README.md) |
| SP04-02 密文 API · F03、F04、F08、F09、S01–S03、B3–B5、E01／E03／E09 | `joinedOperations` 連到核准入口、項目服務實收、SQLite 行和唯一 v3 勝方。 [上游報告](../sp04-02/README.md) |
| SP04-03 可信瀏覽器頁 · F08–F11、S01–S04、B2–B4、E03／E08／E09 | 同一操作的欄位預期、頁面版本、實際解密摘要、鎖定與拒絕提示；另以原單卡契約端回歸 Chrome 和 Firefox 各三條 AC。 [上游報告](../sp04-03/README.md) · [單卡回歸](./editor-regression.json) |

另從最終 ZIP 解壓後，以全新 Firefox 專案重跑全套流程，取得另一筆 item `0c7a955f-715d-4a85-885c-5df5bc421d30`；Chrome 主案例與免插件第二輪亦直接從解壓包執行。五個驗收專案均已清理。[Firefox 離線包重跑](./firefox-kit-review.json) · [Rancher 與本機版本](./environment.json)

已從包內的 image.tar 實際執行本機 docker load，匯入後的映像 ID 與封裝清單一致。[離線映像匯入證據](./image-load.json)

核對 ZIP 摘要後解壓，照內附 `TRIAL.md` 啟動或獨立重跑。映像 ID 為 `sha256:ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b`。本輪驗收對象是本機主庫持久性；畫面顯示「備份未確認」。異構備份、逐版五秒還原和備份服務 99.99% 留在 D10。後續補驗 AC01 時，依上方操作指引附上獨立驗收者的手動操作紀錄。[本機指引](../../../tools/sprint04-trial/TRIAL.md) · [Sprint 04 看板](../../sprint-04-stories.md)
