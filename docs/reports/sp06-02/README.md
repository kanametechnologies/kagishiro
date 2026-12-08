# SP06-02　將異構備份、排程與首次讀回納入安裝配置

**3 SP · 2026-12-08 · 本機 3/3 條 AC 通過，Owner 已接受本報告。**

**這張 Story 在做什麼。** Owner 指定原 SQLite 資料卷、獨立備份卷、Vault、排程及最低保留期後，一條安裝命令啟動備份。就緒結果必須回答「這個 Vault 的哪一版已經備妥」，並由獨立讀取身分驗簽和讀回那一版的密文、金鑰包裝及附件。交付包含四個服務的配置、安裝與狀態檢查、帶保留期限的排程切點，以及收集正反結果的重跑工具。[原 Story](../../stories/sprint-06/sp06-02.md) · [安裝配置、設定範本與操作指引](../../../core/infra/local/persistent-backup/README.md)

| 本輪證據 | 正式輪 | 新專案複驗 |
| --- | --- | --- |
| Rancher 專案 | `kg-sp0602-dedf8d23543d` | `kg-sp0602-b041ad56c220` |
| 新加坡時間 | 20:41:49 至 20:42:47 | 20:43:23 至 20:44:21 |
| 新增 v1 → 標記刪除 v2 的操作代號前八碼 | `544de4f8` → `b503ccae` | `440b86e5` → `6d014b24` |
| 目的端 signer SHA-256 前十六碼 | `c5d29ff12c8bf8e3` | `c3e70c991bd50834` |
| 原始 JSON | [正式輪](./acceptance.json) | [自動複驗輪](./review.json) |

兩輪皆由 SP06-02 執行者以驗收器操作 Windows 本機 Rancher Desktop Moby 29.1.3、Docker Compose 5.0.1。各用全新的專案、目的卷、來源卷、Vault 識別及合成 Owner 材料。固定 SP04 映像 `sha256:ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b`。原始檔的 `sourceSha256` 記錄取得結果時的九份程式及配置。報告記載兩輪自動實測。

## AC01　安裝就緒必須經獨立讀回

> **AC01**　從配置建立 SQLite 來源與獨立卷上的密文檔案備份，綁定同一來源 ID／Vault ID。首次檢查須由唯讀身分驗簽並讀回合成版本及必要包裝材料。只啟動程序、清冊缺件、來源與目的卷相同或 Vault 錯置時不得回報就緒。

**實測結果　通過。** 兩輪各自先以相同來源／目的卷測得 `volume-isolation` 拒絕，錯 Vault 得 `source-binding / vault-id-mismatch`。空庫即使已啟動所有常駐容器，仍回報 `first-version` 且未就緒。寫入合成 v1 後，正式安裝固定來源切點 1；reader 從目的端各讀回一份 item、keywrap 和附件實體，獨立核對基準與版本簽章、長度及 SHA-256，兩輪均成功。reader 未掛載原資料卷或 archive 卷，只掛唯讀的讀取角色卷。另保留有效簽署清單而暫時移走其引用的 keywrap，兩輪均在 `independent-readback` 停止，結果為未就緒。

**證據定位**　`configuration`、`topology.reader`、`ac01.sameVolumeRejected`、`wrongVaultRejected`、`servicesWithoutVersion`、`firstSource`、`independentReadback` 及 `signedManifestWithMissingKeywrap`；缺件故障記在同一輪第二版已發布之後，重跑同一安裝入口。[正式輪 AC01](./acceptance.json) · [複驗 AC01](./review.json)

## AC02　排程切點、附件、刪除狀態與角色權限

> **AC02**　配置即時工作、定時基準快照、保留期限與讀寫權限。在所有客戶端離線時觸發一次已排定的快照。含附件引用與刪除狀態的基準一致可讀。驗寫入身分無法刪除受保留版本、讀者無法改寫清單。測試可縮短排程及保留時間並記錄配置。

**實測結果　通過。** 設兩秒排程、18 秒最低保留。短命測試客戶端先把包含附件的 v1 及含 D06 合成刪除標記的 v2 透過已接受的 SQLite 版本交易提交；每一版的 item、keywrap 與附件引用屬於同一來源切點。提交程序退出後才啟動基準排程，兩輪的背景服務都自動發布 `trigger=scheduled, cut=2`。新的讀取容器只有唯讀能力與驗收者自己的合成主密碼，從簽署清單取回 keywrap 解包及逐版解密。v1 為存在、v2 為已刪，兩版 item 與附件共四個明文摘要均與原始測資一致。

在同一份未過期切點上，writer 刪 v1 與 reader 改寫基準各得到 HTTP 403。排程清單在切點 1 的保留期內同時列出 1、2；到期後只留下最新切點 2。底層不可覆寫的歷史清冊仍有版本 1、2，可以供 03A 讀回。這個保留參數是排程切點的最低保留期，實體密文與既有簽章使用 append-only 儲存，容量需求依累積歷史計算。

**證據定位**　`ac02.clientExitedBeforeSchedulerUTC`、`policyAfterScheduledCut`、`deleteVersion`、`readbackWithOfflineSource`、`writerDelete`、`readerWrite`、`policyAfterExpiry` 與 `immutableCatalogAfterExpiry`。[正式輪 AC02](./acceptance.json) · [複驗 AC02](./review.json)

## AC03　重裝、重啟與可修復的就緒失敗

> **AC03**　重新執行安裝並重啟 worker。核對同一來源、目的卷、既有清單與信任公鑰。已確認版本可讀、清冊沒有重複項。目的端缺寫入權或首次讀回失敗時，狀態指出失敗的檢查，可修正後重試。

**實測結果　通過。** 在每輪兩個版本皆齊備後重新執行安裝，重啟 worker，再用原設定安裝。每輪重啟前後的 Docker `StartedAt` 不同；安裝輸出的來源與 Vault、兩個卷名、signer 指紋、切點與基準摘要相同。各輪的切點 2 在重裝前後對應同一 SHA-256，版本仍為 [1, 2]，共讀回兩筆 item、兩份 keywrap 與兩筆附件引用。正式輪切點摘要前十六碼 `08a97b4f3e23ae6a`，複驗輪為 `84ad2c684a4ca50a`。

兩輪都暫時替換本輪專案的 writer 能力材料，原命令回報 `write-baseline` 與 HTTP 403；復原後立即就緒。暫移 keywrap 密文時，原命令回報 `independent-readback / referenced object unavailable`；放回同一物件後重試，完整清冊再次通過，沒有重複版本。

**證據定位**　`ac03.reinstall.before/after`、`workerStartedAt`、`catalogBefore/After`、`writeFault/writeRecovered`、`readFault/readRecovered`。[正式輪 AC03](./acceptance.json) · [複驗 AC03](./review.json)

## 適用範圍與重跑

本次從既有 web Vault 的 SQLite 格式及項目交易建立合成來源，附件引用及加密刪除標記作為版本測資。03A 的災時設備授權、01 的實際來源配置接線及完整產品的刪除操作分別由其 Story 驗收。四個服務都是 `network_mode: none`，主機、Rancher 引擎與實體儲存共用。兩份原始結果均有 `cleaned=true`。VPS 異地存取、跨區費用、五秒期限與完整曆月可用性仍需各自配置的實測。

可依指引在新專案重跑並保留新證據。首次接線演練曾因驗收器假定只有切點 1、2 而停止；空庫排程合法地先發布了切點 0。正式判定核對 1、2 均在保留期內，納入可存在的空基準。需求 F02、F04、F21、F28，S03、S05–S07，B5、B7，E02／E07／E09。[重跑入口](../../../core/infra/local/persistent-backup/acceptance/verify.py)
