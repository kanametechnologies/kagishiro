# SP01-04 離線制品驗簽工具

這套 Node.js 標準函式庫工具為 Sprint 測試發布者建立 Ed25519 簽章。Owner 驗證時需要預先核對的公開金鑰指紋、公開金鑰、預期版本及實際收到的檔案。驗證器只讀取本機檔案。傳回 exit code 0 代表清單與內容均符合預期，1 代表停止。已留存的案例可以直接重驗。[固定材料及結果](../../docs/reports/sp01-04/README.md)

## 自行建立測試發布

從儲存庫根目錄執行。以下使用 PowerShell。每輪採用新的暫存目錄。

```powershell
$work = Join-Path ([IO.Path]::GetTempPath()) ('kagishiro-release-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null
$keys = Join-Path $work 'publisher'
$meta = Join-Path $work 'metadata'
$payload = Join-Path $work 'payload'
New-Item -ItemType Directory -Path $payload | Out-Null
Copy-Item 'docs/reports/sp01-04/evidence/original/payload/*' -Destination $payload

$enrollment = node tools/release-lab/cli.mjs keygen $keys | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'keygen failed' }
$ownerPin = $enrollment.fingerprint
$pub = Join-Path $keys 'public.pem'
node tools/release-lab/cli.mjs sign (Join-Path $keys 'private.pem') 'sp01-04.local.1' $payload $meta
if ($LASTEXITCODE -ne 0) { throw 'sign failed' }
node tools/release-lab/cli.mjs verify $ownerPin $pub 'sp01-04.local.1' $payload $meta
if ($LASTEXITCODE -ne 0) { throw 'verification failed' }
```

1. 測試發布者保管私鑰。Owner 在收取制品前，把核准的公鑰指紋及預期專案版本直接從測試發布者交接到自己的驗證環境。本機範例以 `$ownerPin` 保留當時的指紋。若從收到的清單抄下指紋，便失去獨立核對依據。
2. 將固定版套件、配置及 S1／L 放入 `$payload` 各自的相對位置後重新簽一輪，即可供 Integration Story 使用。每次輸出至新的 `$meta`。簽署者從整棵目錄讀取普通檔案，包括子目錄。清單涵蓋專案、用途、版本、簽署金鑰指紋、相對路徑及逐檔 SHA-256。簽章涵蓋 `manifest.json` 實際位元組。簽章檔為 `manifest.sig`。簽署與核對期間應保持輸入目錄穩定。
3. 接收端使用自己的可信驗證器、核准指紋及預期版本，核驗簽章後再重算實收檔案。增加或減少檔案、內容被換、簽章不符、版本不符均會停止。驗證器不安裝或執行任何制品。後續整合須在通過後使用同一份已驗的位元組。
4. 範例私鑰只供本機測試。測試結束後可移除自己建立的專用暫存目錄。重跑全部案例可用 `node tools/release-lab/exercise.mjs <新輸出目錄>`；該演練在記憶體產生兩組金鑰，輸出只含公鑰、簽章、合成制品及結果。
