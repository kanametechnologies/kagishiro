# SP06-INT2　本機 Vault 讀寫、備份還原、匯出與刪除整合驗收

**2026-12-09，Owner 接受本報告，Sprint 06 結案。AC01、AC02 通過。AC03 的整庫加密匯出與兩份 CSV 已在本機驗證，1Password 與 macOS「密碼」的實際匯入分列待驗。**

**Story 內容（5 SP）**　作為接手的驗收者，我要確認第二批功能使用第一批已交付的持久化服務，在版本更新、敏感操作失敗和備份還原後仍可核對同一批資料。[原 Story 與 AC](../../stories/sprint-06/sp06-int2.md)

2026-12-09 00:54:06–00:58:07（UTC+8），在 Windows 本機 Rancher Desktop WSL（Docker Engine 29.1.3）從空專案 `kg-sp06int2-676d70817c` 啟動。整輪只有一個合成 Vault `vault-72c1626745fa29945855fbb1`。兩個免插件客戶端各用獨立設備金鑰與加密設定檔。甲完成首台註冊，乙沿用 SP06-05 的「已配對設備」測試資料，兩者各自登入並經實際入口讀寫。本輪涵蓋已授權後的操作。Chrome 配對介面及 Owner 的 Mac 實機見證另行驗收。測後本次專案剩餘容器及卷均為 0。[機器證據](./acceptance.json) · [重跑程式](../../../tools/sprint06-int2/acceptance.py)

## AC01　兩台設備讀寫及逐版還原｜通過

> 以 INT1 安裝及首次還原流程啟動。甲經 05／06 建立多類項目及附件，乙修改並重新拉取。對保留的每一版做備份及隔離讀回，連接清單、操作 ID、欄位與檔案摘要。驗一筆並行衝突只產生一個勝方版本。

| 實測 | 觀測結果 | 證據欄位 |
| --- | --- | --- |
| 空白安裝、首次備份與還原 | 核對 INT1 試用包 SHA-256 及四個沿用入口的內容。從空卷寫入第一筆登入資料，再停止來源服務。獨立讀者用原 Master Password 及授權設備讀回，標題、帳號、密碼、網址四個摘要全數相符。 | `inputs.kitSha256`、`initial.backup`、`initial.firstRead`、`initial.isolation` |
| 甲寫、乙讀改並重新拉取 | 兩台設備核對到同一批 10 筆 item，涵蓋登入、密碼、聯絡人、地址、支付卡、安全筆記、證件、文件八類。乙修改登入與筆記，並將文件附件由 64 KiB 替換為 1 MiB。甲讀回乙寫的新版，乙也重新拉取。另有一份 4 KiB 同名證件附件，三組版本均按內容摘要核對。 | `online.deviceA/deviceB`、`online.aliases`、`online.files`、`online.bRefetchSha256` |
| 同一版本兩筆並行修改 | 甲、乙均基於登入 v2 送出更新。乙取得 HTTP 200，甲取得 409。主庫版本列及備份事件各只增加一筆 v3，對應乙的操作 ID。落敗操作在最終備份中共 0 筆。 | `race.before/after`、`race.writes`、`scheduledVersionReads` |
| 隔離主庫逐版讀取 | 共 24/24 版，含 14 個有效版本、10 個刪除標記。每列核對來源、Vault、序號、item、版本、原操作 ID、簽章清單、寫入前與還原後的內容摘要。含附件的三個歷史版本均還原原始位元組並核對長度與 SHA-256。當時運行中的來源容器、掛載主庫卷的容器均為 0。 | `schedule.isolation`、`scheduledVersionReads[0..23]`，每列附授權與完成回執 |

這輪補齊本機獨立讀者的 `recover-record`，可在取得指定版本的還原授權後讀回完整欄位或刪除標記。終端預設只顯示驗真結果，需要明確指定才顯示私密欄位。附件仍經逐位元組驗證。[操作入口](../../../core/infra/local/versioned-files/README.md) · [逐版原始證據](./acceptance.json)

## AC02　手動與排程快照、刪除及各副本狀態｜通過

> 用 07 建立手動加密快照。以 08 分別驗取消、授權錯置及確認刪除，在中途中斷後重試，核對主庫、保留中備份及另一設備的實際讀取範圍。關閉客戶端後，排程快照仍可由獨立讀者驗真。

| 操作或副本 | 實測結果 | 證據欄位 |
| --- | --- | --- |
| 手動加密快照 | 甲重新確認 Master Password，在第 14 筆提交建立快照。保存在受管卷以外的快照副本可用獨立讀者還原 14/14 版，與同批增量版本逐列相符。錯誤 Master Password 交付 0 筆。 | `manual.operation/baseline/independentVersionReads/wrongPassword` |
| 取消及授權錯置 | 取消刪除，及以文件的授權改刪支付卡，均回 409，各處理 0 個工作項。兩次拒絕後，乙均能讀回原文件附件，相同的 SHA-256。 | `purge.refusals` |
| 刪一筆文件，中途重建後端 | 先完成 1/3 步，再停止並重建後端。對同一操作重送回 409，原工作續做至 3/3，每步恰執行一次。乙取得文件及附件均回 410，另九筆保留，未選支付卡仍可讀。 | `purge.partial/done/retryHttp`、`purge.containerBefore/containerAfter`、`purge.secondaryItemHttp/secondaryFileHttp`、`purge.remainingIds` |
| 刪除整庫後的主庫與設備乙 | 操作共 11 步，完成後待處理為 0。乙重新查詢清單為空，逐一直接讀取原有的 10 個 item ID 都回 410。 | `retirement.operation/processed/remaining/dailyAfter` |
| 選入刪除範圍的受管快照 | 測試保留時間 90 秒。00:56:02（UTC+8）取出當時仍在受管卷的副本，實際讀回文件 v2 的 1 MiB 內容並核對摘要。00:57:17 到期，00:57:18 確認原工作回執為不可用且原目錄已移除。 | `retirement.managedDuringRetention/managedRead/originalBackupReceipt/managedDirectoryGone` |
| 保留歷史的增量備份 | 關閉兩個日常客戶端、入口及 Owner 操作通道。先確認簽章清單沒有第 24 筆檢查點，才啟動本機排程。排程產生該檢查點後隔離來源，獨立讀者驗簽並讀回全部歷史。此目的端採追加寫入，尚無逐版實體到期日。 | `schedule.cutAbsentBefore/event/policy/isolation`、`retirement.incrementalPolicy` |
| Owner 已取走的檔案 | 整庫刪除後，另存的手動快照、加密匯出與兩份已確認產生的明文 CSV 仍能讀回。部署無法遠端收回這些副本。 | `manual.independentVersionReads`、`export.offlineAfterRetirement`、`csv.*.readableAfterRetirement` |

「永久刪除」的可觀測效果取決於副本所屬位置及保留政策。此次驗到日常讀取被拒絕、受管快照按期移除，也驗到已授權讀者仍能從保留中的增量歷史恢復舊值。底層磁碟位元的物理擦除未測量。[各副本回執](./acceptance.json)

## AC03　整庫加密匯出與兩個目標的相容性｜部分完成

> 以 09 產生完整加密匯出，並以 10 產生兩個目標的相容輸出。逐欄核對整庫及兩目標實際試匯、略過列表和附件。複驗取消後的明文殘留為零。報告列明目標版本、環境與缺證，逐卡交叉連結同一批固定產物。

| 產物 | 本輪實測 | 結果及待驗項 |
| --- | --- | --- |
| 整庫加密匯出（KGX） | 刪除前建立匯出，刪除後用停用網路的唯讀 Rancher 容器、原 Master Password 和預先取得的設備簽章指紋驗真。容器只掛入讀者程式及密文。對照寫入前的獨立答案，10/10 筆最新版本、全部標準欄位與自訂欄位、兩個現行附件的內容及檔名摘要均相符。另試錯誤密碼、錯誤簽章者、簽章損壞，三種均被拒。 | 本機通過。`export.sha256`、`export.offlineAfterRetirement.records/files/denied` |
| 1Password 用 CSV | 從同一批 10 筆產生 4 列（兩筆登入、支付卡、安全筆記），逐欄核對 17 個映射值、6 個略過項目及兩個略過附件。 | 來源端通過。SP06-10 記錄 Windows 已裝 1Password 8.12.48.25；沒有專用空庫。實際匯入器版本、匯入筆數與欄位保留情形待驗。`csv.1password` |
| macOS「密碼」用 CSV | 兩筆有網站網址的登入對應 2 列、9 個映射值；8 筆略過，含僅有原生 URI 的登入。兩個附件均列省略。 | 來源端通過。現有宿主為 Windows；macOS、「密碼」版本、實際匯入與欄位保留情形待驗。`csv.apple-passwords` |
| 取消明文輸出 | 兩目標逐一取消。各自輸出路徑不存在，Owner 選定的目錄與取消前比對，新增檔數均為 0。之後經確認產生的兩份 CSV 則各自記錄 SHA-256。 | 本次直接觀測範圍為選定輸出目錄；SP06-10 另有暫存、中斷及重試清理證據。`csv.*.cancelledFilesAdded` |

逐欄清冊列出每筆來源版本、輸出列號、已映射欄位、未映射欄位、自訂欄及略過附件。兩個 `targetReadback` 都保留為空。依 Owner 決定，目標程式的實際試匯排在本機 stack 里程碑之後。[逐項清冊](./acceptance.json) · [目標環境與補驗方法](../sp06-10/README.md) · [里程碑與 macOS 交付](../../memos/local-stack-macos-milestone.md)

## 證據與複核

本卡對應 F04、F08–F12、F20、F21、F28，S01–S03、S05–S07，B2–B7，E01／E02／E03／E07／E08／E09。前三節的證據欄位均指向同一份驗收紀錄。固定輸入包括 INT1 套件及 05–10 各卡報告摘要，並附此次實際執行的元件摘要。[INT1 安裝與首還原](../sp06-int1/README.md) · [05 項目](../sp06-05/README.md) · [06 版本附件](../sp06-06/README.md) · [07 快照](../sp06-07/README.md) · [08 刪除](../sp06-08/README.md) · [09 加密匯出](../sp06-09/README.md) · [10 目標相容性](../sp06-10/README.md)

從 repo 根目錄執行下列命令。第一行驗證輸入摘要、兩台設備、版本與操作鏈、刪除及各輸出回執。第二行額外讀取本輪留在 `.trial/sp06-int2/kg-sp06int2-676d70817c/` 的合成產物，重驗兩套 Ed25519 清單簽章、密文物件與匯出摘要。第三行使用現有本機 Rancher 映像建立全新專案，重做端到端驗收；請指定尚未存在的證據檔名。[複核程式](./review.py) · [本輪驗收紀錄](./acceptance.json)

```powershell
python -B docs/reports/sp06-int2/review.py
python -B docs/reports/sp06-int2/review.py --owner-files
python -Bu tools/sprint06-int2/acceptance.py .trial/sp06-int2-repeat.json
```
