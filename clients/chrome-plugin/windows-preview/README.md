# Windows 試用版 Chrome 離線插件

Owner 從 Windows 安裝器按「準備 Chrome 插件」，選擇與安裝器同一版本的離線 ZIP，依發布者指紋驗證清單。畫面會開啟本次部署的專用 Chrome 與離線指引。請依指引核對 CA、載入固定插件目錄及核對部署；完成設定後可移走 ZIP。[Release 計畫](../../../docs/windows-local-preview-release-plan.md)

## 給打包者

從儲存庫根目錄，在已具備本機 SP07 配對二進位的建置機執行。目標 ZIP 須為新的檔名。

```powershell
python -B clients/chrome-plugin/windows-preview/offline.py build .trial/sp07-04-tools .trial/wrel-new/Kagishiro-0.1.0-preview.3-chrome-offline.zip
```

包內 `metadata.json` 列出試用版、後端協議及所有固定成員的摘要。程式、WASM、第三方授權與 manifest 模板由發行程序核准。安裝器依 WREL-03 驗證發布清單簽章、版本以及 EXE 與 ZIP，才將已驗過的暫存 ZIP 和可信摘要交給 `offline.py prepare`。單獨從網路收到的 ZIP 及其自述摘要不能作為信任依據。

## 安裝器介面

`prepare <安裝狀態目錄> <已驗 ZIP> <固定插件目錄> --sha256 <已簽清單內的 ZIP 摘要>` 以同一份讀入的位元組驗摘要及展開。它核對目前 Rancher 專案、HTTPS 憑證、部署與 Vault，只產生該部署的 `deployment.json`、`pair-trust.json` 與固定埠的 manifest。JS 及 WASM 保留已簽 ZIP 中的位元組。若既有固定目錄與此次預期的逐檔清冊不同，維持原資料並停止。

成功時 stdout 為 JSON，含 `directory`、`profile`、`caFile`、`caSha256`、`deployment`、`vault`、`archiveSha256`、`guide`。失敗時 exit 2 且 stderr 為錯誤訊息。安裝器以回傳的專用 Chrome 使用者資料目錄開啟本地 `guide`，讓 Owner 明確授權匯入該部署的公開 CA 與載入插件。安裝器與設定工具均無須修改日常 Chrome 設定檔或 Windows 信任庫。

## 獨立實測

測試程式使用本機 Rancher 新建立的兩個隔離專案及真實 Chrome，測試資料只在各自的新設定檔。請選新的證據目錄。該測試結束時只回收它建立的 Compose 專案。

```powershell
python -B clients/chrome-plugin/windows-preview/test_windows.py .trial/wrel-new/Kagishiro-0.1.0-preview.3-chrome-offline.zip .trial/wrel02-new-results
```

對每次 HTTP 請求只記公開端點、方法與是否帶認證，並保存實際 TLS／Vault 承諾及 Chrome 畫面。此重驗工具代為操作本次專用設定檔，Owner 的親手同意獨立列證。[WREL-02 驗收報告](../../../docs/reports/wrel-02/README.md)

原生選檔另以 `test_native_load.py <上輪固定插件目錄> <新的專用設定檔> <輸出 JSON>` 重驗。上輪固定目錄為 `.trial/wrel-02/<observations.json 內的 run>/a/Chrome/extension`。它透過專用 Chrome 的原生 Windows 選擇器載入插件一次，讓 Chrome 正常退出，然後在新程序查核已啟用的 ID。Windows 安裝視窗兩個拒絕案例以 `test_error_form.py <含簽署發布清單的目錄> <新的證據目錄>` 重驗。該程式使用獨立的一次性測試簽署者，證據記錄實際 EXE 摘要。
