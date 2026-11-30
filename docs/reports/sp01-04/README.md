# SP01-04 驗收報告｜離線驗證本輪測試制品的來源與內容

**Story 內容（3 SP）**　作為驗收者，我要在開啟測試套件前確認它來自本輪核准的測試發布者，並可辨識被替換的檔案。交付可離線使用的測試驗證器、獨立取得的測試信任錨、已簽署的清單及重跑說明。

合成程式每次啟動會寫下一筆紀錄，讓驗收者確認拒絕發生在執行之前。 [Sprint Story 卡](../../sprint-01-stories.md) · [離線驗簽工具與重跑說明](../../../tools/release-lab/README.md)

**審閱狀態**　兩條 AC 通過技術驗收，Owner 已接受本報告。

## 逐條驗收條件（AC）與結果

| AC 與對應編號 | Story 卡原定的操作與通過條件 | 實際結果與證據 | 技術判定 |
| --- | --- | --- | --- |
| **AC01** · E10 | 依重跑說明將一組可替換的輸入檔製成已簽署的測試清單。在乾淨目錄以預先核對的測試信任錨離線驗證清單簽章，再對交付檔重算摘要。原件通過並能指認專案、版本、簽署者及檔案。 | 以 Owner 事前保存的公開指紋，在乾淨目錄核對清單簽章、專案、版本、簽署者與兩個檔案的摘要。原件通過驗證後啟動一次。[已簽署清單](./evidence/original/metadata/manifest.json) · [啟動紀錄](./evidence/run-original/starts.txt) | **通過** |
| **AC02** · E10 | 分別更換清單所列的一個檔案、改用未核准的測試簽署者。在執行制品前兩輪均遭拒，且能分辨是哪項核對失敗。 | 更換檔案時回報 `DIGEST_MISMATCH`，改用未核准簽署者時回報 `UNAPPROVED_SIGNER`。兩輪的實際啟動次數均為 0。[逐輪驗證與啟動結果](./evidence/acceptance.json) | **通過** |

| 項目 | 紀錄 |
| --- | --- |
| 執行時間、角色、環境 | 2026-11-30 23:09 新加坡時間。Codex 執行並由主協作者獨立複驗，Windows x64 10.0.26100、Node.js v22.6.0。 |
| 受測版本 | 驗證器格式 `kagishiro-offline-manifest/1`，專案 `kagishiro`，用途 `sprint-test-artifacts`，測試發布版本 `sp01-04.test.1`。 |
| 需求／證據 | F22–F24、F27、F28。E10 的測試制品、發布來源與執行前判定。 |
| 簽署者身分 | 本輪核准的 Ed25519 公開金鑰，以其 SPKI DER 的 SHA-256 辨認。Owner 在產生制品前直接從測試發布者取得並獨立保存。 |

## AC01　核對原件

先建立 Owner 的信任根，再產生發布材料。演練以分離的本機目錄代表兩個角色，沒有連到正式渠道。先前留存的核准指紋為 `cb6f856f0cbd9a66f7760442dd84025ee4c9089a7dd1dbc419952b875b54d211`。驗證器先比對這個指紋、簽署者與清單簽章，再核對已簽的專案、用途、版本及實收檔案。演練全程只持久化公鑰。[Owner 留存的公鑰](./evidence/owner-trust/approved.pem) · [核准清單](./evidence/original/metadata/manifest.json) · [簽章](./evidence/original/metadata/manifest.sig)

| 實收檔 | 此輪核對通過的 SHA-256 |
| --- | --- |
| config.json | `71539c2ec8553be5424290b28e58f893521490103203a4008713b757fcfbbfc7` |
| probe.mjs | `907b1d06965cbaeb77268f7fee268b538886f167f72242e510d8b3ddf1c6060d` |

在乾淨接收目錄以已核准公鑰驗真後，驗證器回傳 exit 0，兩個摘要與預期相符。演練驅動程式取得成功結果才啟動合成探針，探針在該輪專屬紀錄寫入一行。**AC01 通過。** [正例啟動紀錄](./evidence/run-original/starts.txt)

## AC02　分辨拒絕原因及實際啟動次數

每輪從空的執行目錄開始。驅動程式取得驗證器的 exit code 與判定後，才決定是否啟動探針。最後按落地的啟動標記計數。正例的一次啟動也確認同一觀測方法能測到執行。[演練程式](../../../tools/release-lab/exercise.mjs)

| 輪次 | 改動 | 預期與實際判定 | 啟動次數 |
| --- | --- | --- | ---: |
| 原件對照 | 原清單與原兩檔 | 接受，exit 0 | 1 |
| 內容被換 | 保留原清單、簽章及探針，只將 config.json 內的 S1 換成 L | 逐檔核對在 config.json 遇到 `DIGEST_MISMATCH`，exit 1 | 0 |
| 未核准的簽署者 | 另一個測試發布者簽相同版本與原兩檔。其簽章在自己的公鑰下核驗成功 | Owner 仍使用原信任錨，清單中的簽署者被判 `UNAPPROVED_SIGNER`，exit 1 | 0 |

兩個拒絕案例的時點及原因均符合 AC，**AC02 通過**。原始機器紀錄保留外部簽署者的指紋及驗證對照。[替換檔](./evidence/changed/payload/config.json) · [未核准者簽署的清單](./evidence/foreign/metadata/manifest.json) · [逐輪結果](./evidence/acceptance.json)

## 重跑與審閱

在儲存庫根目錄依序執行。第一個命令離線重驗本輪固定證據，第二個命令以新產生的測試金鑰和新目錄重建原件及兩種故障。不同輪次會產生不同簽章與公鑰指紋，應比較判定與啟動計數。

```powershell
$base = 'docs/reports/sp01-04/evidence'
$pin = 'cb6f856f0cbd9a66f7760442dd84025ee4c9089a7dd1dbc419952b875b54d211'
node tools/release-lab/cli.mjs verify $pin "$base/owner-trust/approved.pem" 'sp01-04.test.1' "$base/original/payload" "$base/original/metadata"
$out = Join-Path ([IO.Path]::GetTempPath()) ('kagishiro-04-' + [guid]::NewGuid())
node tools/release-lab/exercise.mjs $out
node --test tools/release-lab/release.test.mjs
```

另一次以新的私鑰實際執行命令列 keygen、sign、verify，完成兩個輸入檔的往返。回歸測試另驗錯公開信任錨、錯版本、在核准簽署者名下無效的簽章，以及多出一個檔案，均遭拒絕。主協作者用固定材料核驗原件，再從乾淨目錄建立新簽署者重跑三輪，實際啟動次數相同。[工具與 Integration Story 使用方法](../../../tools/release-lab/README.md)

此報告支持本機測試發布者與一組固定檔案的執行前核驗。正式瀏覽器商店授權、IaC 實際部署、金鑰輪替／撤銷、供應者停運演練及驗證後至實際安裝的交接仍依 D11 後續取證。Owner 與發布者的可信接洽及驗證器取得方式在本次演練由本機預置；要宣告真實部署支援時須另行驗證。若他人能同時更換驗證器及 Owner 保存的指紋，本輪結論不適用。[D11 第一階段驗收範圍](../../d11-stage1-release-trust-test-checklist.md)

**Owner 審閱決定**　已接受。
