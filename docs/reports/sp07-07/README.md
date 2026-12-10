# SP07-07 驗收報告｜在同一個 Chrome Vault 讀寫版本化附件

**5 SP。AC01、AC02、AC03 通過本機技術驗收，Owner 已接受報告。**

**Story 內容**　Owner 可以在已配對的 Chrome 插件建立文件、換上同名的新附件、下載目前版本。主庫離線時，原授權設備可以從異構備份分別核准、驗真並下載指定版本。設備目錄、獨立讀者與備份仍可用是此次災備演練的條件。[原始 Story Card](../../stories/sprint-07/sp07-07.md) · [Owner 操作指引](../../../core/infra/local/chrome-files/README.md)

**實測環境**　2026-12-10，Windows 上的 Rancher Desktop WSL Distribution 29.1.3、指定的本機映像、Google Chrome 158.0.8127.108。正式輪使用一次性專案 `kg-sp0707-f26acfac5529`。Chrome 使用獨立設定檔與安裝 CA，從本機簡訊與 Email 測試收件器完成配對，原 SP06 設備核准。使用 Chrome 的實際檔案輸入欄、下載目錄和設備私鑰。所有 Download 的長度和 SHA-256 均由瀏覽器外重讀落盤檔案取得。[正式輪原始證據](run.json)

## AC01｜同名檔替換、重拉與逐版獨立讀取

> 在 Chrome 建立文件並保存一個附件 v1，選另一份同名異內容附件修改為 v2。重新拉取當前文件並下載 v2；以獨立授權讀者分別讀取 v1、v2，逐版比對原 ID、版本、檔名、長度及整檔 SHA-256，各與預先保存的兩組答案吻合。

**實測通過。** 寫入前對四份合成原檔取摘要。Chrome 在同一個 item `0ee80b05-7cb3-48ce-b19f-081f4075b2d5` 把附件從 v1 換為 v2。重新向 Gateway 取得當前版本後，Chrome 下載的是 v2 的完整內容。另一台已授權 SP06 客戶端用自己的身分重新讀回 v1、v2。兩者的設備指紋不同。

| 版本 | Chrome 提交的操作 ID | 原檔名 | 長度（bytes） | 原檔與實際讀回的整檔 SHA-256 |
|---|---|---|---:|---|
| v1 | `c25cf921-6f8e-4613-b3fa-cc8f0e79dbf3` | `file-name-f26acfac5529.bin` | 1,234 | `8fc4a031006fb67f89aea4d9e94f490e0f0b49f892dde2474a35969620c5177e` |
| v2 | `3783be5b-6d99-4423-a337-1ceb62b91642` | `file-name-f26acfac5529.bin` | 7,901 | `07d2c584826b97b297cb4b2cf83fb122a86f8ead27016c54dc8f36f30b5f9770` |

**證據**　`answers` 是預先計算的答案，`AC01.writes` 是兩次提交回執，`AC01.current` 與 `download` 是 Chrome 重拉及下載，`AC01.independent` 是另一次獨立讀取的兩個落盤結果。對應 F04、F10–F12、F21、S02–S04 及 E01、E08、E09。[正式輪](run.json) · [Chrome 文件操作](../../../clients/chrome-plugin/files/documents.js) · [獨立讀者](../../../core/infra/local/versioned-files/file_client.py)

## AC02｜100 MiB 邊界、取消與鎖定

> 以 100 MiB 及多 1 byte 的合成檔分別操作。上限值能提交並讀回相同摘要，超限在提交前顯示原因，舊版本與備份事件數維持原值。選檔後取消或在提交前鎖定也不新增可見版本。

**實測通過。** Chrome 將 104,857,600 bytes 的 `limit.bin` 提交成同一文件的 v3，重拉下載的整檔 SHA-256 為 `3d46ae6932e30070053d7dd98f02b681de0c8e07ec0af9b740a0a2360b961f6f`，與原檔相同。下表每列均從真實本機檔案欄選取測資。對照依據是來源的逐版備份事件表及 Gateway 實際收到的附件 PUT／POST 數量。

| 操作 | 頁面結果 | 可見版本與備份事件 | 累計附件 PUT／POST |
|---|---|---|---:|
| v3 完整讀回後的基準 | 成功 | v1、v2、v3 共 3 筆 | 6 |
| 選 104,857,601 bytes 再按儲存 | 顯示「單檔上限為 100 MiB」 | 3 筆，原操作 ID 全同 | 6 |
| 選檔後取消 | `cancelled` | 3 筆，原操作 ID 全同 | 6 |
| 選檔後、提交前鎖定 | `locked` | 3 筆，原操作 ID 全同 | 6 |

**證據**　`AC02.before` 保留 v1–v3 的序號、item ID、版本、操作 ID、密文摘要。各負例的 `cases[].feed` 與基準逐列相等，`fileMutations` 也維持原值。對應 F04、F10–F12、F21、S02–S04 及 E01、E08、E09。[逐案回執與觀測](run.json) · [檔案路由與原子提交](../../../core/infra/local/versioned-files/file_server.py)

## AC03｜來源隔離、原設備固定版本授權與異構還原

> 災前從原部署核對獨立讀者與檢查點的信任資料。兩版備齊後停止來源服務，核對主庫卷使用中掛載為 0。由原 Chrome 設備以其不可匯出的設備鍵在可信端核准獨立讀取，完成授權及讀取回執，從異構備份還原兩份附件。留存版本、操作 ID、長度及摘要，以及應用流量、主庫及備份抽驗的合成檔名／內容標記命中數 0。

**實測通過。** 來源先從已提交的三版建立檢查點，異構讀者重新驗證全部成員及物件。Chrome 在原部署仍在線時以 Master Password、Owner 登入、日常 MFA 核對預先配置的讀者、簽署者與 cut 3，儲存該信任資料的摘要。已釘選基線的 SHA-256 為 `e0f1d8f730147b334f406483792112f00440efec36213f43ad2ba8cc54bade51`。

停止整個來源專案及連到主庫的備份工作程序後，查詢執行中容器對主庫具名卷的掛載數為 **0**。重新開啟原 Chrome 設定檔，透過原生目錄欄選擇檔案備份，再輸入原 Master Password。v1、v2 各自以 Chrome 不可匯出的 P-256 私鑰簽署獨立的挑戰、固定版本與清單摘要。讀者逐次檢查獨立設備目錄，返回 `allowed` 與 `read-complete`。Chrome 驗簽及驗證明文後才下載。兩份落盤檔案逐版符合 AC01 表列的 ID、版本、操作 ID、檔名、長度及 SHA-256。完成後主庫掛載數仍為 **0**。

| 取證位置 | 正式輪範圍 | 合成檔名／內容標記命中 |
|---|---|---:|
| Gateway TLS 終端的應用請求與回應 | 60 筆，共 209,840,906 bytes，含標頭及完整的大檔輸入／輸出 | 0 |
| 獨立災備授權端的應用請求與回應 | 8 筆，共 12,671 bytes | 0 |
| 主庫卷 | 10 個實體檔，含資料庫與來源物件 | 0 |
| 異構檔案備份 | 13 個檔，含檢查點、版本及密文物件 | 0 |

使用同一組五個合成檔名／內容標記掃描，計數針對本次樣本。量測器另有陽性對照，刻意放入標記時共檢出三個。100 MiB 陰性對照為零。設備及讀者公鑰、兩份設備簽章與六份讀者簽章都在 `AC03.signedReceipts`。可離線驗證它們與 Chrome 收到的逐版訊息完全一致。對應 F10–F12、F21、F22、S02–S04、S07 及 E01、E07–E09。[完整回執與標記抽驗](run.json) · [量測器陽性與陰性對照](wire-control.json) · [獨立簽章複核](verify_signatures.py)

## 重跑與驗收邊界

**第二個空白部署複跑通過。** 專案 `kg-sp0707-6a3228772d5e` 在部署前先將四個檔案的名稱、長度與 SHA-256 寫入答案檔，答案檔本身的 SHA-256 為 `1904edf4c2b74ec6beacfd391c983fb085c1dc739cff40e4845f294edf5491cf`。使用不同設備、Vault、item 及簽章，重新完成三條 AC。Gateway 60 筆、DR 端 8 筆、主庫 10 檔及備份 13 檔的命中數均為 0。兩輪的獨立驗簽均通過，測試專案的容器、具名卷與網路已清理。[部署前答案檔](repeat/expected-files.json) · [複跑回執](repeat/run.json)

從專案根目錄執行。第一行重驗現有證據。第二行用專用 Chrome 設定檔、新的 Rancher 專案和具名卷跑完整流程。需本機已安裝 Chrome、Rancher Desktop、Node、Python 與既有的離線配對工具。工具可透過 SP07-04 的 `control.py compile` 在現有快取中建立。正式流程在結束後清理自己的專案。

```text
python -B docs/reports/sp07-07/review.py
python -Bu core/infra/local/chrome-files/acceptance/run.py --output .trial/sp0707-my-evidence
```

這是實際 Chrome 的本機自動化驗收。災備演練涵蓋原設備、獨立設備目錄和已配置讀者仍可用的情境。檔案格式、上限、簽章核對及測資生成器可沿用至 macOS 一鍵安裝包。macOS 的實際 CA、檔案選擇、下載權限及效能繼續列待驗。[驗收驅動器](../../../core/infra/local/chrome-files/acceptance/run.py) · [復原測項](../../../core/infra/local/chrome-files/acceptance/exercise.py)

