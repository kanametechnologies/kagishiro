# SP06-03B　由備份還原到空白資料卷並恢復讀寫

**3 SP，3/3 條 AC 通過，Owner 已接受本報告。** 這張 Story 讓仍持有原授權設備與原 Master Password 的 Owner，在本機主庫卷不可用時，先確認可取回的歷史，再從獨立檔案備份重建 SQLite 到空白卷。當主庫曾提交更新版本而備份落後時，Owner 可以取回已備妥的內容，替代服務會阻擋可能造成歷史分岔的寫入。[Story 卡](../../stories/sprint-06/sp06-03b.md) · [操作指引與重跑命令](../../../core/infra/local/volume-restore/README.md)

兩輪皆由 SP06-03B 執行者透過合成 Owner 與自動化確認摘要在 Windows 本機 Rancher Desktop Moby 29.1.3 實測。資料操作使用免插件 SP06-01 CLI、原加密設備設定檔與受信 HTTPS Gateway。目的端使用 SP06-02 的獨立檔案卷和讀取身分。03A verifier、設備公鑰與目的端 signer 在停原主庫前即已固定。兩輪各有全新卷、TLS 身分、Owner、item、設備及設備撤銷事件。

| 正式輪 | 已提交／備妥 | 專案及替代卷 | 新加坡時間（已釘選至最終稽核） | 切點 2 簽署清單 SHA-256 前綴 |
| --- | --- | --- | --- | --- |
| 可續寫 | v2／v2 | `kg-sp0603b-cdc0db8569`，`kg-sp0603b-cdc0db8569_recovered` | 2026-12-08 21:08:50–21:10:27 | `e7cbca0bee29aa9f` |
| 歷史缺口 | v3／v2 | `kg-sp0603b-26641a6f95`，`kg-sp0603b-26641a6f95_recovered` | 2026-12-08 21:09:33–21:10:52 | `2cb68c7df806a96c` |

## AC01　通過

> 停止原寫入入口並卸載原主庫卷。Owner 預覽並確認部署、Vault、可還原切點及資料範圍。從固定備份在乾淨卷還原。逐項比對 ID、版本、密文摘要及附件。錯置 Vault、清單缺件或無法核對當前授權時，替代入口維持關閉，故障演練期間保留的原卷不被覆寫。

**實測結果。** 各先透過原 Gateway 新增、修改同一 item，將固定測資的兩份加密附件物件和版本引用備妥。備份切點 2 含兩份 item 密文、同一版本封套的兩筆引用及兩版各一個附件。停止原 stack、移除舊 worker 和 snapshot 後，以 Docker 檢查運行與已停止容器，掛載原卷數均為 0。程式先列部署、來源、Vault、切點、目的卷和各版引用，測試端以完整的本輪預覽摘要確認。替代卷初始為空，還原後另從它的 SQLite 與物件檔作唯讀稽核，依 item ID、版本、operation 和每一物件的實際長度及 SHA-256 對回簽署清單。兩輪的 v1、v2 全數相符。

兩輪各自提供錯誤 Vault、移走一份已簽署清單引用的實體附件，以及將即時設備目錄切成無法核實。分別收到 `restore scope mismatch`、`missing or corrupt attachment`、`authority unavailable`，回環入口在每次拒絕後均無法連線。錯誤的 Owner 確認摘要亦遭拒絕。兩輪各在隔離後與整輪完成時以一次性唯讀稽核程序比對原卷 8 個檔案／連結，清冊摘要各自完全相同。

**證據。** 核對 `prepared`、`pinnedReaderBeforeLoss`、`inputInventory`、`negative`、`preview`、`originalHashBefore/After`、`originalMountsAfter`。替代卷稽核的 `readback.versions[].objects` 是從已還原的內容重新計算。F04、F20、F21、F28，S02、S03、S06、S07，B4、B5、B7，E02／E07／E09。[可續寫輪](./complete.json) · [缺口輪](./history-gap.json) · [替代卷獨立稽核](./replacement-readback.json)

## AC02　通過

> 在切換前中斷還原，再由相同切點重試。部分寫入的新卷不能對外服務，重試結果沒有重複項目或事件。以單一寫入入口啟用後，原已撤銷設備仍被拒，合法設備用原主密碼讀回已備妥的 v2。若來源另有尚未備齊的 v3，預覽與結果均明示最後可還原到 v2。已知有更新歷史時，在能證明可安全續寫前維持唯讀。

**實測結果。** 第 1 版寫入暫存 SQLite 並提交後，直接以退出碼 75 結束還原程序。新卷查得 1 筆持久資料，原回環埠仍關閉。用相同切點及確認摘要重試，得到唯一 v1、v2 與原操作 ID。另在替代卷切換權已落盤、主機部署設定仍指向原卷的邊界中斷控制流程。送不同摘要遭拒且入口仍關閉，以原摘要重試驗明新卷、當前授權及綁定，接續啟用。使用舊 SP06-01 設定副本嘗試啟動原卷，前置檢查回傳 `source fencing mismatch`。替代專案只有 gateway 發布一個回環埠。

缺口輪先停備份 worker 和排程，再從原 Gateway 提交及成功讀回 v3。預覽和啟用結果均顯示 `trustedSourceHead=3`、`recoverableCut=2`、`mode=read-only`。原合法設備用原主密碼重新開啟設備設定檔，取得新會話並解密 v2，四欄摘要全符。相同設備以有效證明提交另一筆加密 v3，預期前版為 2，操作 `1e38e6db-50c9-47dd-8757-e65676a82400` 收到 HTTP 409 `recovery-history-gap-read-only`。再讀仍是 v2，資料卷實查也只有 v1、v2。

兩輪的第二台設備都在撤銷前成功讀取 item，隨後由 Owner 透過已簽署的管理操作撤銷。替代卷啟用後，這台設備各自取得新的身分憑證並提交自己的設備證明，兩輪均收到 HTTP 403 `device-revoked`。

**證據。** `timeline`、`partial`、`preview`、`restored.alreadyCommitted`、`revocation`、`revokedSession`、`singlePublishedGateway`、`fieldsAndReadback`、`databaseRows` 及 `staleConfig`。F09–F12、F20、F21，S02、S03、S06、S07，B2、B4、B5、B7，E02／E03／E06／E07／E09。[歷史缺口、拒寫及原版讀回](./history-gap.json) · [可續寫輪的中斷及授權對照](./complete.json)

## AC03　通過

> 在只有 v1、v2 已提交的對照輪切換至新卷，再更新同一筆成 v3。版本接續、寫後重讀正確，該新版本可由 02 的目的端及 03A 的獨立讀者驗真。原卷未掛載。留存替代卷名、切換順序、備份切點、讀寫及還原回執。

**實測結果。** 對照輪的 item `14a327dd-31c0-401b-ac38-04de6a148c4c` 在切換時只有 v1、v2，均有目的端簽署清單。以新的備份來源卷設定重新綁定原 signer、原目的卷及邏輯來源。原授權設備經替代 Gateway 寫入 v3，操作 `e496050b-fa94-4542-9657-97d373220209`，寫後重讀四欄吻合。目的端核對切點 3。獨立 03A 讀者從原釘選的切點 2 驗證到 v3 增量，經原設備簽署挑戰、核准及完成回執，v3 清單摘要為 `6771f2834ce7c9ca77c44a3cbfcb38b43ffc9d8bceec7ed62bc30961b4146615`。其四欄和事前摘要全部相符。另讀回 v2 的 514-byte 附件，摘要亦與預期一致。v3 測資只有密碼欄位，附件版本核對另由 v1、v2 涵蓋。

切換後實查 SQLite 只有三筆版本事件，順序、來源 item、operation 與密文摘要逐版對回回執。稽核三版所有引用物件均和目的端相符。舊來源卷在續寫與災時讀者驗收期間均未掛入服務。兩輪的服務已關閉，原卷與替代卷保留於本機可供唯讀複查。

**證據。** `precutReceipts` 收錄本輪原與替代來源的三筆提交回執，`fieldsAndReadback.backupCut3` 是 02 對替代來源的讀回；`independentReads` 列 03A 逐版設備授權、清單摘要、實讀四欄及附件，與 `expectedFieldDigests`、`expectedAttachments` 比對。F04、F09、F20、F21、F28，S02、S03、S06、S07，B2、B4、B5、B7，E02／E03／E06／E07／E09。[正式輪回執](./complete.json) · [逐版實體內容稽核](./replacement-readback.json) · [獨立讀者入口](../../../core/infra/local/persistent-restore/native_reader.py)

## 驗收範圍

本次模擬主庫卷不可用，部署身分、當前設備目錄、獨立備份及原設備仍在。第二設備以既有配對的合成公鑰準備，正向讀取、撤銷與重開會話均實際經 Gateway。兩個固定附件的前置資料沿用 SP04 合成介面。Host 端獨立讀者沿用 03A 的驗簽、設備授權與解密程序。實體主機斷電、VPS 跨主機切換、所有設備遺失和插件整合另行驗收。原 03A 免插件網頁另跑了相容性回歸，兩個版本、七個拒絕案例與日誌標記檢查都有獨立紀錄。[03A 網頁相容性回歸](./reader-regression.json) · [兩輪驗收程式](../../../core/infra/local/volume-restore/acceptance.py) · [唯讀稽核程式](../../../core/infra/local/volume-restore/audit.py)
