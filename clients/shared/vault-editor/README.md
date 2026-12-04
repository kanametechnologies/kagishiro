# 本地登入項目編輯器

SP04-03 的擴充頁提供登入項目的新增、編輯、拉取、鎖定及未確認儲存的重試。驗收用本機契約端接受獨立的短效測試會話憑證，將它綁定到首次成功簽署請求的設備。Owner 的 Master Password 只輸入擴充頁另一個欄位。請使用合成帳密和獨立的瀏覽器測試設定檔。

## 手動試用單卡

從儲存庫根目錄啟動契約端，在另一個終端機建置與該地址綁定的套件。留著契約端與其終端機，直到完成原設定檔的關閉與重開測試。

```powershell
node clients/shared/vault-editor/serve-contract.mjs
```

```powershell
python -B clients/shared/vault-editor/build.py .local-editor-build --origin http://127.0.0.1:18743 --contract
```

1. Chrome 以「載入未封裝項目」選擇 `.local-editor-build/chromium`。Firefox 可在該測試設定檔的 `about:debugging` 暫時載入 `.local-editor-build/firefox.zip`。兩款瀏覽器要各啟動一輪契約端，取得各自的測試會話。
2. 點選擴充套件工具列圖示，或使用安裝時開啟的套件頁面。輸入自選 Master Password，並在「本地測試會話憑證」欄位貼上契約端終端機的短效值。第一次會建立此設定檔的測試 Vault。後續用原設定檔解鎖。
3. 填寫登入項目並按「儲存」，修改後儲存成 v2。按「重新拉取」讀回主庫版本。主庫回執與備份狀態分開顯示。
4. 按「鎖定」或關閉瀏覽器。用原設定檔再開同一套件，Firefox 暫時安裝可能需要重載相同 ZIP。輸入正確的 Master Password 和測試會話後，拉取同一個項目 ID。按契約端終端機的 Enter 結束測試並清除該輪暫存資料。

套件的 `--contract` 選項允許一個固定 HTTP 回環測試來源。省略此選項時建置只接受 HTTPS 回環端點。套件保留非匯出設備簽署鍵、非匯出 Owner 金鑰材料、受包裝的 Vault Key 與項目 ID。本地測試會話、明文欄位與解鎖後的 Vault Key 隨頁面上鎖清除。正式首機、Rancher 部署與身分服務的接線由 SP04-INT1 驗收。

[Story Card](../../../docs/stories/sprint-04/sp04-03.md) · [驗收報告](../../../docs/reports/sp04-03/README.md)
