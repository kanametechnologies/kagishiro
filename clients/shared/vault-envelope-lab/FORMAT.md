# SP02-01 可攜密文實驗格式 v1

此草案供 SP02-01、後續 SP02-02 比對位元組。輸入限 SP01-02 固定的單一 Owner 測資。A 以同一 Owner 材料解一個日常包裝；B 的兩個設備各自有一個日常包裝。每案每份快照含一筆 P3 與一份二進位附件。正式格式、KDF 成本及最低支援平台仍待選定。[驗收報告與金鑰持有人](../../../docs/reports/sp02-01/README.md)

## 編碼與上下文

外層為 UTF-8 JSON。二進位欄位使用無填充 base64url。寫入器輸出的外層 JSON 用兩空格縮排，檔尾一個 LF，便於重算整檔摘要；讀取器以欄位值進行驗真。參與金鑰派生與關聯資料的內層陣列採 UTF-8 JSON，無空白、無 BOM，整數為十進位，字串無正規化，非 ASCII 字元保留原字元。分隔界線由 JSON 陣列結構決定。

1. 設 `J(x)` 為上述內層陣列位元組。表頭 `H` 依次為 `[format, version, suite, candidate, deployment, owner, vault, snapshot, vaultGeneration, kdf.name, kdf.N, kdf.r, kdf.p, kdf.salt]`。`format` 為 `kagishiro-envelope`，`version`、`vaultGeneration` 均為整數 1。v1 唯一套件為 `scrypt-hkdf-sha256-aes256gcm-v1`。
2. 每份封包有 `purpose, id, revision, nonce, ciphertext, tag`。將 `[purpose,id,revision]` 接在 H 的尾端，得到陣列 C。HKDF-SHA-256 的 info 為 `J(["key", ...C])`、輸出 32 bytes。AES-256-GCM 的 AAD 為 `J(["aad", ...C])`、nonce 12 bytes、tag 16 bytes。只在 GCM 驗真成功後使用結果。
3. 驗收端從可信測試清單提供預期部署、Owner、Vault、快照、用途、物件 ID 及世代。解析拒絕未知格式與 KDF 參數。每次快照讀取核對 P3 與附件的標記後才呼叫收件端一次；任一失敗即零交付。這一版未涵蓋「已簽且完整的舊快照究竟是不是最新版」，該問題歸 D06。

## 四類封包

`P` 為 scrypt(主密碼位元組，16-byte salt，N=32768，r=8，p=1，dkLen=32)。Node 與 Python 讀寫器都採固定參數，記憶體上限 64 MiB。N、r、p 代表本次實驗可重建配置，正式版待量測 Argon2id 及候選參數。[RFC 7914](https://www.rfc-editor.org/rfc/rfc7914.html) · [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html) · [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final)

| 用途／id | HKDF 輸入材料 | HKDF salt | GCM 保護內容 |
| --- | --- | --- | --- |
| `daily-vault-key`／A 的 `owner` 或 B 的 `device-a`、`device-b` | 該世代的 32-byte 本地材料 | P | 本案 32-byte Vault Key |
| `recovery-vault-key`／`owner` | P | 公開 KDF salt | 同一 Vault Key |
| `record`／`P3` | Vault Key | 公開 KDF salt | `J([type,title,username,password,url])`。公開標頭只需物件 ID 及版本 |
| `attachment`／`att-01` | Vault Key | 公開 KDF salt | 附件原始位元組，不經文字轉換 |

日常包裝位於 `daily[slot]`。選用免 Kit 配置時另含 `recovery`。記錄及附件分別位於 `objects.record`、`objects.attachment`。S1 的 P3 版本為 1，L 為 2；兩份的附件版本皆為 1。所有層次使用不同用途；驗收時另把一個記錄封包改名置入附件位置，GCM 驗真失敗。

## 公開輸入與調用方式

固定輸入只供測試。定義 `F(label)` 為 SHA-256(UTF-8(`kagishiro/sp02-01/public-fixture/` ＋ label)) 的原始 32 bytes。下列用 `A|B` 表示該檔的候選字母，用 `/1`、`/2` 表示材料世代。向量及報告均以別名描述測試秘密。

| 輸入 | 重建規則 |
| --- | --- |
| 正確／錯誤 Master Password | `F("correct-input")`、`F("incorrect-input")` 的小寫 hex 字串，各轉為 64 個 ASCII bytes |
| Vault Key／公開 scrypt salt | `F("<案>/vault-key")`；`F("<案>/salt")` 的前 16 bytes |
| A 日常材料 | `F("A/owner/1")`，L 輪替對照為 `F("A/owner/2")` |
| B 日常材料 | `F("B/device-a/1")` 和 `F("B/device-b/1")`；L 輪替只更改甲設備至 `F("B/device-a/2")` |
| 拒絕測試的其他材料 | `F("session-placeholder")` 代入日常材料；只量測能否打開包裝 |
| 固定 nonce | SHA-256(`J(["fixture-nonce", ...C])`) 的前 12 bytes。產生器先核對固定來源檔摘要；變更輸入須另立測試版本。跨檔重用的相同封包是同一筆向量。 |
| 固定業務輸入 | 部署 `deploy-fixture`、Owner `owner-fixture`、Vault `vault-fixture`；S1／L 的 P3 與附件取自 SP01-02，驗收答案另存。讀取器的驗收入口先將答案 JSON 的 CRLF 還原為 LF，再以 UTF-8 核對 SP01-02 原答案檔 SHA-256 `f2a2251e13251829dc995c2a06b58a95ec9f1049dea1ee53f779d0f9168093e4`。 [快照](../../../test-fixtures/vault-history/snapshots) · [獨立答案](../../../test-fixtures/vault-history/review/answers.json) · [獨立答案原始摘要](../../../docs/reports/sp01-02/evidence.json) |

真實產品須使用客戶端 CSPRNG 產生 Vault Key、Owner／設備材料及每個密碼配置的 salt，並為同一加密金鑰確保 nonce 不會重用（包括重試、並行寫入及備份還原）。固定向量的可預測輸入絕不能用於實際庫。產品的 nonce 配置、成本量測與金鑰清除待審。此原型只有固定資料的產生入口。

重建可使用 Python 3.12、`cryptography==48.0.0` 和 Node 22.6。指令與獨立讀取驗收在報告內。[固定寫入器](./writer.py) · [獨立讀取器](./reader.mjs) · [驗收入口](./exercise.mjs)
