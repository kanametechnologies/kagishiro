# SP02-03 驗收報告｜由獨立驗證端確認乾淨設備的本次主密碼證明

**Story 內容（5 SP）**　作為遺失舊設備的 Owner，我需要在從未持有舊金鑰的新設備使用現行 Master Password，讓災前已信任的驗證端確認本次要求後才允許發碼。以規格中的 OPAQUE 作待驗候選；驗證會話與 Vault 解密材料分開。[Sprint 02 Story](../../sprint-02-stories.md#sp02-03由獨立驗證端確認乾淨設備的本次主密碼證明)

**驗收結果**　AC01、AC02 在本機實驗範圍均通過，交 Owner 審閱。首輪 28 筆判定。複驗保留原案例，擴充到 31 筆，涵蓋兩條正向路徑與 27 筆拒絕。兩條正向路徑各分兩步記錄：簽出一張許可後，兩個合成出口各收一次事件。全部案例中新設備的 Vault 讀權在操作前後皆為 0。[首輪逐案紀錄](./run-01.json) · [複驗逐案紀錄](./run-02.json)

| 輪次 | 驗收人與時間（新加坡） | 環境及輸入 |
| --- | --- | --- |
| 首輪 | Codex 本地執行，2026-12-01 00:55:49 | Windows amd64、Go 1.26.5，預設鎖定依賴。新建獨立端、災前登記、乾淨設備角色。 |
| 複驗 | Codex 本地執行，2026-12-01 00:56:51 | 重新產生整套隨機金鑰、主密碼、設備及請求。新增「已知標籤搭配陌生私鑰」、「上一筆 KE3 搭配新請求」、「途中用途變更」；核對三段交握欄位與長度。 |

**需求與邊界**　對應 D01 V03／V07、D09 A2／B 的發碼前關卡、D04-03。F07／F08 對應主密碼及新設備持有證明，F20／F21 對應設備遺失與遷移，S01–S03 對應分層授權、零知識資料邊界與金鑰分工。B2 涵蓋乾淨客戶端的本機金鑰，B3 核對預先信任的驗證端及本次會話，B7 核對災前獨立登記與聯絡點世代。E01 收錄公開向量及資料／金鑰可見範圍，E03 收錄雙端判定與出口計數。[驗證總計畫](../../mvp-validation-master-plan.md) · [D09 恢復清單](../../d09-stage1-recovery-test-checklist.md)

## AC01　公開向量、相互驗證及一次性許可

> 以固定協議實作核對公開正反向量。隔離舊設備，乾淨客戶端核對預置信任錨，與災前登記的獨立端完成相互驗證及新設備持有證明；正確主密碼只產生一個本次有效、限時且具上述交易欄位的發碼許可。此刻新設備尚未獲 Vault 讀取權。

**判定：通過（本地）。** 災前客戶端使用合成主密碼建立 OPAQUE 登記後退出並清理交握狀態。獨立端只取得序列化登記紀錄，並持有自己的靜態金鑰、OPRF seed 及現行聯絡點世代。恢復時另建全新 OPAQUE client 與 Ed25519 設備金鑰，從可信設定取回公開驗證端指紋，沒有沿用舊設備的金鑰或工作階段。Owner 記得的合成主密碼只輸入客戶端。[測試與角色初始化](../../../core/recovery/proof-lab/proof_test.go) · [獨立聯絡點測資](../../../test-fixtures/vault-history/snapshots/contact-authority.json)

| 測項與預期 | 實測結果 | 證據 |
| --- | --- | --- |
| 固定版本重算公開向量；無效 client MAC 應拒絕 | `github.com/bytemare/opaque v0.18.0` 通過 Ristretto255、P-256 共 4 組正式交握及 2 組未登記帳號的模擬回覆。上游略過 Curve25519。另核對 RFC C.1.1.4 的公開 KE3，正本接受，只改首位元的自建負例拒絕。RFC 的模擬回覆驗證未登記帳號的行為，錯密碼另有下方實測。 | [上游實測](./upstream-vectors.txt) · [RFC 9807 附錄 C](https://www.rfc-editor.org/rfc/rfc9807.html#appendix-C) · [上游向量測試](https://github.com/bytemare/opaque/blob/v0.18.0/tests/vectors_test.go) |
| A2 遺失所有舊設備；兩端及新設備持有證明均應成功，再簽發一張短效許可 | 客戶端先核對預置信任錨，再驗 KE2；獨立端驗 KE3、OPAQUE 會話金鑰對完整交易的 MAC，以及交易所指設備對同一交易的 Ed25519 簽章。首次 `A2-positive-proof` 實測增量為「許可 1、SMS 0、Email 0」。有效許可交本機記錄器後為「0、1、1」。操作前後新設備讀權皆為 false。 | [複驗 A2 交易及計數](./run-02.json) · [客戶端與驗證端](../../../core/recovery/proof-lab/proof.go) |
| B 遷移；同一交易兩次同時結束，只有一個有效結果 | 設定目標部署 `new-deployment-fixture`、快照 `S1`，兩個 goroutine 同步起跑。一個取得許可，一個得到 `no-live-request`。原交易交記錄器後兩出口各 1，讀權仍為 0。 | [複驗 B 交易與兩個出口](./run-02.json) · [並行斷言](../../../core/recovery/proof-lab/proof_test.go) |
| 許可限本人、本次、本設備、未過期且限用途 | 核對 Owner、來源部署、Vault、用途、聯絡點世代、請求 ID、設備與驗證端指紋、起訖秒數，遷移另核對目標部署與快照。逐一修改 12 個欄位，12 次均為 `permit-context-mismatch`，兩出口維持 0；原上下文仍可使用一次。簽章後或許可簽發後到達 90 秒期限分別拒絕；已兌現許可再用得到 `no-live-permit`。 | [交易與逐欄拒絕](./run-02.json) |

兩個正向交易的各自請求 ID、完整公開指紋及 `issuedUnix`／`expiresUnix` 均收入 JSON。有效時間採 `issued ≤ now < expires`，90 秒為此實驗選用的期限。報告的開始時間是實際 UTC；案例內以可控制時鐘推進到截止瞬間。讀權探針使用獨立的合成授權名單，另有已授權鍵可讀的正向控制。[複驗原始紀錄](./run-02.json)

## AC02　拒絕條件與服務端可見資料

> 分別使用錯主密碼、先前成功結果、不相符的新公鑰、過時聯絡點或未知驗證端。每輪許可數皆為 0，兩個合成通知出口各為 0；清單核對證明交換不含 Master Password、未包裝 Vault Key 或可供離線開庫的完整恢復包裝。

**判定：通過（本地）。** 下表的數字是每次操作前後的計數增量。需要一份先前成功結果或已簽許可時先獨立建立該前置條件。每次拒絕前後皆核對新設備讀權為 false。[逐案輸入、決定及計數](./run-02.json)

| 輸入／預期拒絕階段 | 第一個實際拒絕點 | 許可／SMS／Email |
| --- | --- | --- |
| 錯主密碼 | 客戶端 `client-authentication-failed`，無法完成 KE3 | 0／0／0 |
| 再送已成功的同一請求；將舊 KE3 放進另一個新請求 | 分別在獨立端得到 `no-live-request`、`server-authentication-failed` | 兩輪各 0／0／0 |
| 原會話仍正確，換成另一支設備金鑰及該設備自己的有效簽章；原公鑰搭配無效簽章 | 兩者均在獨立端得到 `device-proof-failed` | 兩輪各 0／0／0 |
| 以舊世代起手；交握之後、簽許可之前聯絡點輪替；簽發之後、交記錄器之前輪替 | 開始、結束、兌現三處各自核對現行世代，皆得到 `stale-contact-generation` | 三輪各 0／0／0 |
| 陌生驗證端；另一個持有獨立私鑰的端點沿用可信公開標籤 | 首案在產生 KE1 前得到 `untrusted-verifier`；次案在客戶端驗 KE2 時得到 `client-authentication-failed` | 兩輪各 0／0／0 |
| MAC 失效、交易用途被換、請求或許可屆期、第二次兌現、許可欄位置換 | 分別命中會話綁定、交易比對、期限與一次性狀態檢查；各拒絕碼見紀錄 | 各輪 0／0／0 |

### 交換欄位與持有人（E01）

| 階段或持有人 | 核實的資料 |
| --- | --- |
| 災前登記與獨立端 | 本地客戶端送 OPAQUE 盲化登記請求，驗證端回 OPRF 評估及公開金鑰。上傳欄位為客戶端協議公鑰、masking key、OPAQUE envelope。此 envelope 供密碼協議驗證使用。驗證端另持 OPRF seed、AKE 私鑰與合成聯絡點世代。 |
| 新設備 → 驗證端 | 已核對的 `intent`、新設備公鑰、96 bytes 的 KE1。最後一封含交易、64 bytes 的 KE3、設備公鑰、設備簽章及交易 MAC。 |
| 驗證端 → 新設備 | 帶交易的 320 bytes KE2，內含 OPRF 評估、遮罩回覆、nonce、暫時公鑰及服務端 MAC。 |
| 交握成功後 | 雙方各自導出會話金鑰。驗證端通過 KE3 才可用它核對交易 MAC；客戶端清除無需使用的 export key。設備私鑰留在客戶端，本地許可柄只在驗證端與內部記錄器之間傳遞。 |

複驗將實際首封、中段、末封以及交易的欄位名稱與固定清單作完整比對，同時檢查 KE1／KE2／KE3 長度及訊息中是否出現此次合成主密碼明碼。此實驗的兩端都沒有匯入 Vault Key 或離線恢復包裝。這支持「此次證明交換」的資料邊界。若驗證端登記檔與 OPRF 秘密一併失陷，仍有離線猜測風險；若另外取得整份可攜加密備份，其風險另見 D01。發碼前關卡無法取代備份密碼強度或後續認證。[欄位與協議長度](./run-02.json) · [RFC 9807 安全考量](https://www.rfc-editor.org/rfc/rfc9807.html#section-10) · [D01 密鑰生命週期清單](../../d01-stage2-key-lifecycle-test-checklist.md)

## 複驗方法與限制

從 Kagishiro 根目錄執行。首次需取得 Go 1.26 工具鏈與依賴。已快取後可設 `GOPROXY=off` 完成本機複驗。`-evidence` 只接受新檔名，保留歷史輪次。

```powershell
Set-Location core/recovery/proof-lab
go mod download
go mod verify
$env:GOPROXY = 'off'
go test -mod=readonly -count=1 -v github.com/bytemare/opaque/tests -run '^TestOpaqueVectors$'
go test -mod=readonly -count=1 -v . -args '-evidence=../../../docs/reports/sp02-03/run-owner-01.json'
go vet -mod=readonly ./...
```

| 固定制品 | 驗證識別值 |
| --- | --- |
| OPAQUE Go 模組 v0.18.0 | `h1:R0a5Xayu26uE/+ge2j0YZKotFgMuy5F9KkQTxiBPWX8=`；本輪 `go mod verify` 回報 `all modules verified`。 |
| 上游 `tests/vectors.json` SHA-256 | `d87a1d0e770e24b14050e6c19c4ac463a6eee576fbd263f5cf20da4d6acb05be` |
| 複驗 `proof.go`／`proof_test.go` SHA-256 | `c1de866cced9b23030af9806d12dce5f00e6d467a119baec21e4c155f3a4c6ea`／`020919a27ea1c6b159c2ea9e66381a290f8b8fdd1d8b8031b8dfc57afb080f5c` |
| 複驗 `run-02.json` SHA-256 | `413adef52271da19d8648f1aab7f55f9260552e1b5592397cdecadc9a6bd9d30` |

以上 SHA-256 取自 LF 換行的檔案。主驗收者另在停用模組下載的情況下連續重跑本地測試三次，每次均得到 31 筆判定，並行提交同一遷移證明只核發一張許可。

公開向量使用 Identity KSF；本地恢復交握採 Ristretto255、SHA-512、套件預設 Argon2id（3 次、64 MiB、4 lanes）及本實驗專用 context。套件作者標明此實作尚未獨立稽核。D01／D09 定案前仍需獨立密碼學審查、信任錨的分發與輪替，以及真正隔離故障域的持久化與重啟驗證。[上游固定版本](https://github.com/bytemare/opaque/tree/v0.18.0) · [鎖定依賴](../../../core/recovery/proof-lab/go.sum)

驗證端、災前客戶端、全新客戶端、權限探針與通知記錄器在同一台主機的測試程序中分別持有資料。實際跨機部署、瀏覽器金鑰隔離、簡訊與 Email 挑戰完成、設備授權與 Vault 解密仍需各自的證據。此報告交付 E01／E03 的發碼前子項，Owner 可依兩條 AC 決定接受或 rework。
