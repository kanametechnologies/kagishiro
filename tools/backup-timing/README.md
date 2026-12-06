# SP04-10 逐版備份計時判讀器

`judge.py` 接受一輪來源提交、指定目的端觀測與 E07 隔離讀回資料，輸出每個版本的延遲界線及判定。金鑰、權限、密文與清單的驗真由實際採樣端執行；本工具消費其可追溯的結果。合成觀測、固定答案與整合報告分別保存。[完整觀測範例](../../docs/reports/sp04-10/observations.json) · [獨立期望值](./known-answers.csv) · [單卡驗收報告](../../docs/reports/sp04-10/README.md)

## 執行

在專案根目錄的 PowerShell 內執行。驗收器使用本機 Rancher 的既有映像、全新容器、唯讀工作目錄及停用網路，完成後移除自己的容器。輸出檔名需為新檔。不同 seed 會改變四份輸入清冊順序。

```powershell
python -B tools/backup-timing/run.py docs/reports/sp04-10/my-review.json --seed 2031
```

若已備妥一輪觀測，可直接在相同本機映像執行正式判讀入口。最後的 JSON 含全部逐版成果；有失敗或不足的版本時仍會輸出報告。

```powershell
$clockTools = (Resolve-Path tools/backup-timing).Path
$image = 'sha256:ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b'
Get-Content -Raw -Encoding utf8 docs/reports/sp04-10/observations.json | docker run --rm -i --pull=never --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true --user 65532:65532 --mount "type=bind,source=$clockTools,target=/work,readonly" $image /usr/bin/python3 -B /work/judge.py -
```

## 觀測檔

每檔指定 `schema=kagishiro/backup-timing/1`、`runId`、`target` 及 `referenceClock`。每筆的 `key` 為有序陣列 **[部署、Vault、item、正整數版本、操作 ID]**，名稱使用非空別名。所有時間均為整數奈秒，避免浮點數捨入造成邊界誤判。一次執行只接受一個已指定的災時目的端。

| 區段 | 採樣端應提供的內容 |
| --- | --- |
| `clocks`（E02） | 每個時鐘的名稱與來源、校正證據 `calibrationId`、共同參照 `referenceClock`、參照時間減本地時間 `referenceMinusLocalNs`、偏差上限 `maxErrorNs`、採樣間隔 `sampleIntervalNs`。兩端都用同一單調時鐘時可用零偏移；若不同程序／重開機時基無可靠對照，維持未知並留下缺證原因。 |
| `durableLedger`（E09） | 從來源的完整耐久提交清冊取 `key`、`group`（`normal` 或 `fault`）、`durableCommit`、`requiredMaterials` 與 `expectedContentSha256`。後者來自驗收端事前獨立預期，應覆蓋欄位、刪除狀態、各附件的版本、長度與內容。必需材料使用版本化物件識別，包含基準／增量、金鑰包裝與附件；依格式需要加入可信檢查點。 |
| 每個時間觀測 | `id` 指向可複核的原始事件，`clock` 參照校正表，`loNs`、`hiNs` 夾住事件並已包括採樣間隔。判讀器再各向外加上偏差上限。T0 的 `basis` 接受 `durable-record` 或 `commit-bracket`。後者須以交易前與確認耐久後兩個觀測夾住提交；只有 precommit 或欠缺歷史 T0 時，保留該列。 |
| `destinationObservations`（E02／E09） | 按 `key` 提供同一 `target`、`independentReader=true` 及 `complete`。完成紀錄含已驗真且固定的 `manifest`、核實齊備的 `materials`、`observed` 及 `basis`。可用首次耐久且可讀的發布證據 `durable-first-publication`，或以最後確認不齊至首次確認齊備夾住事件的 `last-missing-to-first-complete`。若僅有延後的一次讀取，只能得到上界，不能以該時刻宣稱精確 T1。 |
| 故障及補傳 | 在同一目的端列保留 `missing.material`、`missing.observed` 及最終 `complete`；`ack` 可另記完成回覆到達時間。缺件探測時刻的下界已超過原 T0 上界五秒，該版已證實逾時。重新發送合併 `attempts` 的 `replay`，保留原 T0；`conflict` 與 `not-committed` 另列。結果尚未知時留待來源查明，不能任意歸入成功或未提交。 |
| `isolatedRestores`（E07） | 每版附 `key`、相同 `target`、`manifest`、來源隔離 `isolated=true` 及 `isolationId`、讀回證據 `id`、完整還原耗時 `elapsedNs`。正常回讀填 `result=read`、實際 `actualKey` 與重建內容的 `contentSha256`。已確認缺件填 `confirmed-missing` 與 `missingMaterial`；若固定目的端目錄已證缺版，填 `confirmed-missing-version` 及 `inventorySnapshot`，並保留該目錄的隔離讀取證據。單純缺少一筆讀回報告只能判證據不足。 |

## 讀取結果

完整不可變版本的 T0 區間為 [a,b]、T1 區間為 [c,d] 時，`delayBoundsNs` 給出 [max(0,c−b), d−a]。上界 ≤5,000,000,000 且相同版本的隔離讀回吻合才通過；下界超過門檻則失敗。誤差跨界、不可對時或完成時間證據矛盾列證據不足。獨立讀回確證錯版／缺件時列失敗。若已知同一物件先耐久完成，再於固定版本探測中被標成遺失，須核對證據的時序與版本一致性。

`rows` 連回提交、目的端和隔離讀取證據；`inventoryDiagnostics` 列缺列、重複、孤立或無法對帳的操作。來源權威清冊決定分母；同一已提交版本被重列時僅計一列且保留歧義。若連來源清冊都漏掉中間版本，工具能指出兩個已見版號之間的缺口。整段觀測遺失、或開頭／末尾截短，仍需用來源的獨立快照及切點核對。各組同時呈現總數、各判定數與具有可用上下界的版本數；「最慢」只指這些版本中最大延遲上界。交付整批結果時應逐項覆核清冊異常，不能略過缺時間的版本。
