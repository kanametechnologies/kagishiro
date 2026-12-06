# SP05-06 驗收報告｜把金鑰交付給獲准的新設備，開啟原 Vault

**正式輪與獨立複驗均通過 2/2 條 AC，Owner 已接受報告。**

| 輪次與操作者 | 2026-12-06 新加坡開始時間 | 獨立 Rancher 專案 | 原始輸出 |
| --- | --- | --- | --- |
| 正式輪，SP05-06 實作者 | 22:40:18 | `kg-delivery-4c85249e669f` | [formal.json](./formal.json) |
| 獨立複驗，主代理重新執行同一驗收驅動 | 22:40:45 | `kg-delivery-4ec67576559d` | [reviewer.json](./reviewer.json) |

兩輪各自使用 Chrome 158.0.8127.108 與 Rancher 引擎 29.1.3，均以結束碼 0 完成並清理該輪的卷。兩份主證據記錄的來源檔 SHA-256 相同，兩個事前預期檔與各輪記錄的 SHA-256 相符。

**Story 內容**　作為獲甲批准的乙，我要用自己的私鑰完成交付，讀到甲原先保存的登入項目，然後用自己的會話修改同一個 Vault。單一 Owner 使用三個隔離的 Chrome 設定檔。甲是在 SP04 首次登錄並寫入 v1 的舊設備，乙是依 SP05-01 通過原主密碼、簡訊及 Email 核驗，再依 SP05-02 經甲比對核對碼並批准的新設備。丙與乙使用相同的顯示名稱，各有自己的簽署與收件金鑰。[Story Card](../../stories/sprint-05/sp05-06.md)

**驗收範圍**　3 SP。需求 F04、F07、F09–F12，信任邊界 B2–B5，證據 E03／E05／E09，決策 D01／D03。兩次驗收都以獨立 Rancher Desktop Compose 專案、卷、HTTPS 回環埠、三個空白 Chrome 設定檔及新合成資料執行。甲、乙登入各自的本機 Portal 會話，在可信擴充頁操作同一份 SQLite 主庫。與後續 Sprint 整合的跨瀏覽器、撤銷競爭及異構備份讀回仍由各自的 Story 驗收。

## AC01　只有乙能解包，甲乙可輪流操作同一筆 item

> **AC01**　乙用本次設備持有證明取回只給自己的受保護材料，在可信頁本地解包，經正式的本機入口讀回甲原有 v1，四欄摘要與事前預期相符。乙寫 v2、甲拉回同一 item 的 v2；Vault 識別相同、設備公鑰及會話不同。丙取得相同交付資料也無可用明文。

| 操作與預期 | 實測結果 | 如何核對 |
| --- | --- | --- |
| 甲寫入前，由驗收驅動在瀏覽器外記錄兩個版本的預期值 | 每輪在第一次按「儲存」前另建唯讀用途的預期檔，保存 title、site、username、password 各自的 SHA-256。瀏覽器僅接收當次要輸入的合成欄位 | 比對獨立預期檔、主證據的 `expectedFileSha256`、`recipientV1.fields`、`ownerV2.fields`。[正式輪預期](./formal.expected.json) · [複驗預期](./reviewer.expected.json) |
| 甲比對本機批准後，將原金鑰加密交付給乙。乙須有自己的設備證明及收件私鑰 | 甲核對原請求、雙公鑰指紋及批准編號。對照案例以丙的 JWK 搭配丙的正確指紋，甲的本機核對仍拒絕，當時包數為 0。正常案例的包由甲簽署，在乙的可信頁開啟。丙拿到完全相同的密文並持有正確的合成主密碼，用自己的收件私鑰解密時 AES-GCM 回傳 `OperationError` | `approvalB`、`localApprovalCheck`、`samePacket`、`keys`。[正式輪](./formal.json) · [複驗](./reviewer.json) |
| 乙用自己的會話經原 Gateway 拉回 v1，再將同一 item 更新至 v2。甲重新登入並拉回 v2 | 兩端可信頁顯示的八個欄位摘要均與該輪事前預期相同。主庫只有同一 item 的 v1、v2，v1 的寫入設備為甲，v2 為乙。兩個會話的識別摘要及設備指紋不同，Vault 識別相同 | `sessionA`、`sessionB`、`recipientV1`、`ownerV2`、`finalState.versions`。[正式輪](./formal.json) · [複驗](./reviewer.json) |

## AC02　中斷可續辦，邀請只消耗一次

> **AC02**　分別在甲批准後、乙完成交付前中斷，以及完成但乙遺失回覆時重試。續辦須核對原請求、兩把公鑰與當前授權；最終恰有一次邀請消耗、一筆有效乙登錄及一筆完成事件。到期、撤回或改綁收件方時零新增權利；由後端只改登錄資料不能解開原 v1。

| 操作與預期 | 實測結果 | 如何核對 |
| --- | --- | --- |
| 甲批准並發包後，關閉乙的瀏覽器，再以原設定檔啟動。另試用同一請求改填丙的收件指紋 | 中斷處已有 1 份包、0 次消耗、0 筆乙登錄。重啟後乙使用原簽署及收件金鑰續辦。改綁被拒為 `delivery-binding`，登錄數維持 0 | `interruptBeforeCompletion`、`rebind`。[正式輪](./formal.json) · [複驗](./reviewer.json) |
| 乙完成本地解包並回傳包內的一次性收訖證明。讓伺服器提交後截斷 HTTP 回覆，再經可信頁重試 | 第一次回覆遺失，主庫與設備目錄已提交。重試查到原完成事件，前後逐列相同。最終 1 次邀請消耗、1 筆有效乙登錄、1 筆配對完成事件。兩端均能以該狀態進行上述 v1／v2 的實際讀寫 | `lostAcknowledgement`、`finalState.consumptions`、`registrations`、`deviceEvents`。[正式輪](./formal.json) · [複驗](./reviewer.json) |
| 另建兩份真正獲准的丙請求，分別由丙撤回、推進部署時鐘使其到期，再逐一領取 | 兩次均回傳 `approval-unavailable`。最終權威目錄僅甲、乙，丙兩份請求各有 0 次消耗、0 筆有效登錄及 0 筆完成事件 | `withdrawal`、`expiry`、`finalState`。[正式輪](./formal.json) · [複驗](./reviewer.json) |
| 在隔離卷中只將丙加入登錄與權威目錄，讓丙以自己的會話拉取真正的 v1，再移除測試登錄 | 丙經 Gateway 收到 HTTP 200 與 v1 密文。即使使用相同主密碼及原記錄 salt，丙的本機金鑰對原 v1 解密仍回傳 `OperationError`。測試登錄未產生完成事件 | `registerOnly` 的版本、密文摘要及解密結果，可與 `finalState.versions` 的 v1 對照。[正式輪](./formal.json) · [複驗](./reviewer.json) |

## 金鑰持有人與資料流

| 材料 | 持有人與用途 |
| --- | --- |
| 設備簽署私鑰 | 甲、乙、丙各自的可信設定檔。WebCrypto ECDSA P-256 私鑰不可匯出，向 Gateway 提交新設備持有證明。甲另以此鍵簽署交付包。 |
| 收件與發包私鑰 | 乙持有自己的不可匯出 ECDH P-256 收件私鑰。甲每次準備新包時產生短暫 ECDH 私鑰，使用批准指定的乙公鑰與主密碼導出的材料產生 AES-GCM 包裝金鑰。丙持有獨立收件鍵。 |
| 原 Vault 金鑰與設備本地包裝材料 | 原金鑰由甲在可信頁解開。乙在本機驗甲簽章、驗部署及請求、解包後，以自己的不可匯出 HKDF 材料和原主密碼重新包裝。兩端使用同一 Vault 金鑰，各自保存不同的本機保護材料。 |
| 服務端材料 | 主庫與配對服務只需公開金鑰、授權記錄、簽署過的加密包、收訖承諾摘要與 item 密文。完成時核對收訖證明，將邀請消耗、乙登錄及完成事件放在同一 SQLite 交易中。 |

## 重跑

SP05-04 更新共用擴充頁的登入流程後，另開第三個 Rancher 專案 `kg-delivery-83250b1e0a68` 重跑本卡。乙與甲仍分別讀回符合事前四欄摘要的 v1、v2。回覆遺失後重試，邀請消耗、乙的登錄及完成事件各維持一筆。[共用登入更新後的回歸紀錄](./after-shared-login.json) · [該輪寫入前的四欄摘要](./after-shared-login.expected.json)

本機交付服務沿用原 Rancher 入口，疊加 [SP05-01／02 配對配置](../../../core/enrollment/pair-request/compose.yaml) 及 [SP05-06 交付配置](../../../core/enrollment/pair-delivery/compose.yaml)。[擴充套件組裝](../../../tools/pair-delivery/build.py) 將交付按鈕加入同一個可信配對頁。甲輸入原主密碼與本次 Portal 連線碼並選「送交已批准的設備」。乙在「在新設備顯示核對資訊」取得該次批准編號，輸入原主密碼後選「以此設備領取或續辦」，再回到原 Vault 編輯器。驗收驅動另疊加私有的中斷及時鐘控制，以便重現指定的中斷點。[測試配置](../../../core/enrollment/pair-delivery/acceptance.yaml)

在本機 Rancher Desktop、Chrome、SP04 已快取映像與 SP05-01 離線 Go 工具鏈環境下，於 repo 根目錄選一個新輸出檔案。驅動先保存同名 `.expected.json`，驗收完成再保存主證據。正式輪與複驗使用自動化驅動，設備均位於同一台 Windows 主機。[驗收驅動](../../../tools/pair-delivery/verify.py) · [可信頁操作](../../../tools/pair-delivery/browser.mjs) · [交付服務](../../../core/enrollment/pair-delivery/delivery.py)

```powershell
python -B tools/pair-delivery/verify.py docs/reports/sp05-06/my-review.json
```
