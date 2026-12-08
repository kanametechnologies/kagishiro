# 免插件版本化項目客戶端

此客戶端使用 SP06-01 本機部署、已授權設備的加密設定檔，以及原來的 HTTPS Gateway。服務端接收不透明的項目 ID、預期版本、操作 ID 和密文，每筆寫入沿用 SP04 的原子版本及備份事件。類型、欄位、標題、自訂欄位及一般刪除狀態都在設備上加密。每次修改須帶上使用者選定的舊版號，衝突須重新讀取。[SP06-05 Story](../../../docs/stories/sprint-06/sp06-05.md)

## 從本機操作

以 `$deploy` 指向已安裝的 SP06 專案目錄，`$profile` 指向該專案已授權設備的加密檔案。操作時在可信終端輸入 Master Password。本機測試收件器供應本輪的登入驗證碼。

```powershell
python -B clients/shared/typed-items/cli.py list $deploy $profile
python -B clients/shared/typed-items/cli.py get $deploy $profile --id $itemId
python -B clients/shared/typed-items/cli.py get $deploy $profile --id $itemId --show-fields
python -B clients/shared/typed-items/cli.py remove $deploy $profile --id $itemId --version 2
```

預設列表及查看只顯示 ID、版本、類型及標題；明確指定單筆 `--show-fields` 才顯示隱私欄位。新增、修改可用 `create` 及 `update --id <ID> --version <前版號>`，從標準輸入接收 UTF-8 JSON。合成範例如下。修改的 `fields` 是該類型的完整替換值；省略 `custom` 會保留既有自訂欄位。

```json
{"type":"secure-note","fields":{"title":"合成測試","text":"第一行\n第二行"},"custom":{"區分":"測試"}}
```

## 私有模型與相容

項目由隨機 UUID 識別。密文的驗證上下文綁定既有 Vault、項目 ID 及數值版本。新資料使用 `kagishiro-item-v1`。有效項目攜帶 `state=active`、`type`、`fields` 與 `custom`；兩份欄位表均接受 Unicode 文字。舊版五元素登入陣列可讀，第一次修改會在下一個版本轉成新模型。

| type | 除必填 title 外的欄位 |
| --- | --- |
| login | username、password、site、notes |
| password | password、site、notes |
| identity | subtype、holder、number、issuer、issued、expires、notes |
| contact | name、email、phone、organization、notes |
| address | recipient、street、locality、region、postalCode、country、notes |
| payment-card | holder、number、expiry、securityCode、issuer、notes |
| secure-note | text |

SP06-06 的 document 或含 `attachments` 的 identity 可在混合 Vault 唯讀顯示。私有引用為 `{slot,name,length,sha256}`；slot 是 32 字元小寫十六進位隨機值，name 是檔名，length 是非負明文位元組數，sha256 是明文摘要。此客戶端保存完整引用，變更與刪除須交給文件客戶端處理。驗證失敗會回報錯誤。

一般刪除將 `{schema:"kagishiro-item-v1",state:"deleted"}` 寫成同一 ID 的新版本。重新列出會從 Gateway 取得候選 ID、逐筆驗真及解密，排除最新版本為已刪除者；對該 ID 直接查看或編輯也會回報已刪除。這是線上查詢，未保存持久明文索引。歷史來源版本及既有備份仍可按版本核驗。已到期且被更新切點取代的保留登記可退出排程清冊，現行 append-only 物件仍可能存在。永久刪除按 SP06-08 處理。

## 重跑單卡

從儲存庫根目錄執行以下命令，需要 Windows 本機 Rancher Desktop Moby、既有固定映像、本機 Python 及 SP06-01 的 Python 依賴。工作與證據均請選新的路徑。測試會建立獨立 Compose 專案、埠及卷，並在結束後停止該次來源及備份服務。

```powershell
python -B clients/shared/typed-items/acceptance.py .trial/sp06-05/review-01 .trial/sp06-05/review-01.json
```

可信端使用合成資料及程序內的 Master Password。第二設備由已配對 fixture 建立，使用不同的簽署金鑰、獨立登入會話與同一 Vault 的解密材料。備份讀者使用獨立讀取角色。公開 JSON 只有 ID、版本、摘要、數量與時序。[驗收報告](../../../docs/reports/sp06-05/README.md)
