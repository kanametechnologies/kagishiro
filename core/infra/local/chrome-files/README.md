# Chrome 文件與附件

已配對的 Chrome 設備可以在原 Vault 新增文件、換檔及下載。每版有一個槽，附件的檔名、明文大小、摘要和文件欄位都在 Chrome 加密。Gateway 保存版本化密文與物件對應，逐次檢查會話、設備持有及設備目錄。[設備註冊與專用 Chrome 設定檔](../chrome-devices/README.md)

## 啟用本機文件頁

保留原安裝目錄、已配對設定檔及原本載入的未封裝插件目錄。在設備頁確認本次部署並抄下 `chrome-extension://` 開頭的來源。關閉該設定檔的 Chrome，再從專案根目錄執行以下命令。參數依序是原安裝、已建好的離線配對工具、專用 Chrome 插件來源，以及內含 `chromium/` 與 `checksums.json` 的原套件目錄。啟用器核對現有部署、公鑰釘選與已知後端配置後套用本卡的 overlay。[安裝器](documents.py)

```text
python -B core/infra/local/chrome-files/documents.py enable <installation> <pair-tools> <extension-origin> <plugin-package>
```

1. 重開同一個設定檔，重新載入原路徑的插件。從「設備管理」按「文件與附件」，核對部署。
2. 建立文件時將 ID 留空，填標題、選檔，輸入 Master Password、本機 Owner 登入碼和日常 MFA，按「儲存新版本」。成功回執顯示 ID 與版本。
3. 輸入既有 ID 時先「拉取當前版本並下載」。輸入本次的 Master Password 與登入因素即可核對檔案後下載。選替代檔並儲存會增加版本。舊版本不變。選檔後可取消或鎖定，已完成提交的版本以回執為準。

## 在原部署仍可用時配置災備讀者

需要已完成 SP06 安裝綁定並正在執行的異構備份、原本授權的 Chrome 設備，以及與主庫分開的設備目錄卷。從設備頁抄下原設備的公開 JWK 並存入 JSON。在 Owner 本機關閉 Chrome，依下列命令保持獨立讀者運作。工具從已核對的安裝與備份角色取得固定檢查點，確認每個物件、原簽署者、設備公鑰及啟用狀態。只有公開信任資料會寫入插件套件。[讀者啟動程式](reader_host.py)

```text
python -B core/infra/local/chrome-files/reader_host.py <installation> <plugin-package> <backup.json> <extension-origin> <public-device-jwk.json> <private-reader-workdir>
```

1. 保持讀者命令運作。在原設定檔重新載入相同插件路徑，進入文件頁，勾稽部署、輸入一個屬於該 Vault 的文件 ID、Master Password、本機登入碼與 MFA，按「從原部署核對並保留災備信任資料」。記下來源、設備、cut 與基線摘要。
2. 保留獨立設備目錄、該進程的授權材料以及已驗證的異構備份目錄。授權端每次使用都檢查設備目錄與新鮮度。若重新建立讀者端或要涵蓋更新的 cut，須趁原部署可用時重新核對。此本機交付覆蓋來源停用且獨立讀者仍可用的範圍。
3. 來源停用後，在同一個 Chrome 設定檔開文件頁，選擇已匯出的備份目錄，輸入文件 ID、固定版本、對應的備份事件序號與 Master Password，按「授權災備讀取並下載」。原 Chrome 私鑰簽署固定版本與清單摘要，讀者檢查設備資格，批准與完成回執均驗簽後才能下載。選擇的版本必須在已核對的 cut 以內。

100 MiB 是單檔明文上限。已下載的檔案由 Owner 管理。專用設定檔、CA 匯入、檔案選取與下載權限需在 macOS 實機驗證。[逐條報告與正式取證](../../../../docs/reports/sp07-07/README.md)

