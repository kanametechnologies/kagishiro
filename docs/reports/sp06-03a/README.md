# SP06-03A　從獨立讀取入口驗證並還原指定版本

**AC01、AC02、AC03 通過，Owner 已接受本報告。** 2026-12-08 在本機 Rancher 完成兩輪，使用 Chrome 158.0.8127.108，均停用擴充套件。正式輪指定同一筆 item 的兩版；另一名自動化驗收者以全新部署自行選取 v1 複驗。

**Story 內容**　作為災前已授權的 Owner，我要用原 Master Password 在可信本機客戶端唯讀開啟明確指定的備份版本。交付免插件還原入口、必要材料清單及操作指引。

3 SP。對應 F08–F11、F20、F21、F28，S01–S03、S05；信任邊界 B2、B5、B7；證據 E03／E06／E07／E09。延用 SP04-06 的可攜清單驗證、SP04 網頁金鑰封套與 SP05-08 的獨立當前授權判據。災前設備目錄以 SP05 已配對資料準備，實際瀏覽器各自持有獨立且不可匯出的 P-256 設備鍵。開啟備份時，以原主密碼解鎖封套、以設備鍵簽署限時挑戰，兩項均在瀏覽器執行。[Story 卡](../../stories/sprint-06/sp06-03a.md) · [操作指引與材料清單](../../../core/infra/local/persistent-restore/README.md) · [驗收程式](../../../core/infra/local/persistent-restore/verify.py)

## AC01　切斷來源後逐版讀回

> 切斷來源主庫、原登入服務及 worker。唯讀讀者只能接觸目的端、固定信任材料及獨立的當前授權狀態。以原 Master Password 在客戶端逐版解密，item ID、版本、四欄與附件長度、摘要均符合事前答案。列出實際掛載與可用服務。

**實測結果：通過。** 驗收程式用正常網頁建立、修改同一筆 item，逐版事先保存四欄及附件摘要。先關閉來源專案（登入與 SQLite 同屬 web）、移除 worker 及來源和目的端量測程序，再從異構目的端驗證、匯出及開啟。讀取期間查無容器掛載來源 Vault volume。

| 仍提供服務的元件 | 實際掛載及用途 |
| --- | --- |
| destination | 目的端 `/archive` 及該服務自用的 `/authority`、`/writer`、`/reader` 可寫；`/opt/backup` 唯讀。目的端持有儲存空間。 |
| reader | `/role`、`/opt/backup` 唯讀，只能向目的端讀取；`/exports` 是用來產出本機可攜密文副本的可寫目錄。 |
| pages | `/web` 唯讀，由固定 loopback origin 提供可信還原頁面。 |
| verifier × 2 | 每個設備各有一個 verifier，用不同 loopback 埠。`/identity`、`/authorization`、`/freshness`、`/base`、`/runtime/authority.py` 均唯讀。 |

正式輪的 item 是 `f8f68262-3f5f-4d80-afa3-5c8147dc554c`。兩版皆從原設定檔取得簽署挑戰、核准與完成回條。清單摘要和目標綁定一致；標題、使用者名稱、密碼、網站逐欄 SHA-256 等於事前答案。表中摘要顯示前 16 碼，證據保留完整 64 碼。

| 版本／來源序號 | 清單 SHA-256 前綴 | 四欄相符 | 附件長度 | 讀回附件 SHA-256 前綴 |
| --- | --- | --- | --- | --- |
| v1／1 | `5505876f33cad770` | 4/4 | 345 bytes | `99d4330b76d96ce3` |
| v2／2 | `cd0d9167d2953ac7` | 4/4 | 690 bytes | `877d78c794b7b49d` |

**證據**　`sourceAndWorkerBeforeIsolation`、`duringReads`、`sourceMountsDuringReads` 為實際容器及掛載。比對 `pinsBeforeWrites`、`expected`、`manifests`、`accepted[].authority/fieldHashes/attachments` 可逐版還原驗算。`accepted[].afterClose` 記錄關閉後零欄位、零附件及零選取檔案。[正式輪 acceptance.json](./acceptance.json)

## AC02　無授權或材料不完整時的拒絕

> 以錯誤 Master Password、已撤銷設備、過期或不可核實的授權、缺件及被置換的清單逐一重試。各次交付零明文、零可下載附件，且無新設備登錄或備份寫入。

**實測結果：通過。** 設備 B 先以其自己的原設定檔讀回 v2，再由設備 A 透過 SP05 目錄撤銷 B。以下七次拒絕均為相同固定版本，頁面顯示零明文欄位、零可下載附件。

| 案例 | 當輪最後授權進度 | 頁面拒絕原因 |
| --- | --- | --- |
| 撤銷後仍使用上一版授權快照 | verifier 拒絕 | `stale-authorization` |
| 已撤銷的 B，授權快照更新後 | verifier 拒絕 | `device-revoked` |
| A 使用錯誤 Master Password | 已發挑戰，客戶端解鎖失敗 | `local-unlock` |
| 當前授權過期 | verifier 拒絕 | `authorization-unknown` |
| 移走當前授權檔案 | verifier 拒絕 | `authorization-unknown` |
| 從匯出副本移走所選版本的附件 | 已獲授權，開啟內容時缺件 | `missing-attachment` |
| 以另一個真實、已簽署版本置換所選清單 | 已發挑戰，客戶端版本鏈驗證失敗 | `version-chain` |

兩個目錄快照均為 3 台設備（包括 1 台已在 fixture 中等待配對的設備）；事件數 1 → 2 僅增加指定的撤銷事件。9 個原始匯出檔案逐檔雜湊、目的端清冊／所引物件及來源資料雜湊前後相符。兩項破壞性對照只修改各自的匯出副本。B 的目錄展示名稱沿用 SP05 測資中的「Firefox」，本輪執行瀏覽器實際為兩個不同 Chrome 設定檔。

**證據**　`secondDeviceBeforeRevocation`、`revocationReceipt.receipt`、`denied[].case/status/authority/fieldsDelivered/attachments`、`directoryBefore/After`、`backupFilesCompared`、`archiveUnchanged` 及 `sourceUnchanged`。[正式輪 acceptance.json](./acceptance.json)

## AC03　另一位驗收者獨立選取與查證

> 讓另一名驗收者僅靠交付物選取來源、Vault、item 和版本，完成一次正向及一次拒絕案例。報告可追到清單摘要、授權判定與讀回結果。服務端輸出與日誌不出現主密碼、解密材料或測資明文。

**實測結果：通過。** 第二名驗收者 `integration-reviewer` 在全新的 Rancher 專案，用 `--pick` 在終端選取來源 `ac38c2358039d19bdfd11f72e27ce0b1`、Vault `871fb234-c2f3-437f-bc07-aa420a34a731`、item `487ebaee-59f3-48fa-a24f-555b1d7b8d2b`、v1。該輪瀏覽器由程式操作。對應清單 `c69b36f0167b750194b0c973fbb5bda7890e006e97998d23d12f38a00b909046` 在核准及最終確認中一致。讀回 4/4 欄、1 個 345 bytes 附件並比對全數摘要。相同版本以錯誤主密碼重試收到 `local-unlock`，七個負向案例均零欄位、零下載。

兩輪只留授權判定、公開目標、雜湊與計數。程序在來源關閉前擷取其服務輸出，並掃描 worker、目的端、讀者、網頁與 verifier 的日誌。比對本輪隨機主密碼、派生包裝鍵、Vault 金鑰、封套內簽章材料的常見編碼，以及事前四欄原文。正式輪 13,219 bytes、18 個相異標記，複驗輪 9,651 bytes、17 個相異標記，均零符合；同一組標記也掃描輸出的驗收 JSON。verifier 回傳已簽署的公開挑戰／授權／完成訊息或拒絕原因，服務端的授權紀錄只列決策、目標、設備公鑰指紋與清單摘要。

**證據**　`operator`、`selectionMode`、`selected`、`expected`、`accepted`、`manifests`、`denied`、`logScan` 及 `cleaned`。兩輪設備與資料均獨立產生。[獨立複驗 reviewer.json](./reviewer.json) · [正式輪 acceptance.json](./acceptance.json) · [授權回覆與新鮮度檢查實作](../../../core/infra/local/disaster-reader/verifier.py)

**驗收範圍**　此卡採固定可攜案例獨立驗收，使用 SP04 網頁金鑰封套。常駐來源 A/L 封套與三張卡在同一部署的整合仍待後續 Sprint 06 驗收；VPS、實際 Owner 人工作業及所有舊設備遺失後的新設備恢復均另行驗證。
