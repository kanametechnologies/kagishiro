# SP01-02 單一 Owner 的合成 Vault 歷史

此測資用來分辨讀到的資料時點，讓 D06／D09 與 Sprint 01 整合測試能共用一組公開答案。資料格式為 `kagishiro-history-fixture/1`，所有密碼、設備與聯絡點均為測試別名。[逐條實測報告](../../docs/reports/sp01-02/README.md)

| 輸入 | 用途 |
| --- | --- |
| [S0](./snapshots/S0/vault.json)、[S1](./snapshots/S1/vault.json)、[L](./snapshots/L/vault.json) | 建立後的完整資料、第二份完整快照，以及 S1 之後更新 P3 的最後提交狀態。每個目錄各有一個登錄表、一份二進位附件及 P3 的瀏覽器測試檔。 |
| [S1 的 P3](./snapshots/S1/p3.json)、[L 的 P3](./snapshots/L/p3.json) | SP01-01A 的本機測試檔輸入可直接選取其中一份。欄位 `label` 是該時點 P3 的合成密碼，`version` 是該筆記錄的版本。 |
| [聯絡點版本](./snapshots/contact-authority.json) | 模擬災前獨立保存的 V1→V2 紀錄。整合演練時由獨立身分取用此檔，快照讀者只取得所選時點的目錄。三個資料時點之後才換號。 |
| [驗收者答案](./review/answers.json) | 手寫規格涵蓋所有快照欄位與逐位元組附件答案。驗收者另存 `review/`，執行生成與讀取的環境只需 `fixture.py` 和所選快照。 |

## 本地重跑

從儲存庫根目錄以 Python 3.12 執行下列命令。第一行從兩個空目錄各重建一次，比對逐項答案及既有快照，再寫一份新證據檔。最後一行是指定反例，正確結果為 exit 1，差異只屬於 P3。

```powershell
$result = Join-Path (Get-Location) ('sp01-02-review-' + [guid]::NewGuid() + '.json')
python -B test-fixtures/vault-history/review/rehearse.py $result
python -B test-fixtures/vault-history/fixture.py read test-fixtures/vault-history/snapshots/S1 P3
python -B test-fixtures/vault-history/review/verify.py test-fixtures/vault-history/snapshots/S1 S1
python -B test-fixtures/vault-history/review/verify.py test-fixtures/vault-history/snapshots/S1 L
```

另需自行產生測資時，使用 `python -B test-fixtures/vault-history/fixture.py build <新目錄>`。讀取工具接受完整快照並將選定登入記錄輸出為單筆瀏覽器 JSON。S1 讀取已刪除的 P2 應以 exit 1 結束，標準輸出為空。正式加密格式、還原授權及異地儲存演練沿用後續 Sprint 的驗收條件。
