# 本機 Owner 手動加密備份

在已安裝 SP06 常駐部署及異構備份的 Windows／Rancher Desktop Moby 主機使用。受信端須備有原設備加密設定檔、Master Password、Python 的 cryptography／PyJWT 及 Node 22。確認私鑰由 SP05 的 `createPolicyKey` 產生，私鑰包裝留在 Owner 端。每次提交呼叫 `signPolicyChange` 重新解鎖，用一次性挑戰綁定部署來源、Vault、設備、操作、目標、版本、操作 ID 與期限。[SP06-07 Story](../../../../docs/stories/sprint-06/sp06-07.md)

## 接到自己已安裝的本機專案

從儲存庫根目錄執行。將路徑換成這個專案目前的部署、原設備設定檔、已安裝並核對簽署者的備份配置，以及同一台可信設備上保存操作金鑰的目錄。替代來源啟用後，使用切換後的備份配置。

```powershell
$tool = 'core/infra/local/manual-backup'
$deploy = 'D:/Kagishiro/installation/deployment.json'
$profile = 'D:/Kagishiro/owner.enc'
$backup = 'D:/Kagishiro/backup.json'
$policy = 'D:/Kagishiro/local-owner-policy'
python -B "$tool/configure.py" "$deploy" "$profile" "$backup" "$policy"
```

初次配置信任所在主機的部署操作者。指令核對既有備份綁定、來源、Vault 及設備設定檔，向本機要求原 Master Password，建立獨立操作金鑰，將設備與操作公鑰、Gateway CA 與目的端簽署者指紋釘選於 `public-trust.json`。只將此公開檔提供給服務；服務在自己的持久卷保存初始綁定的摘要。請保留 `policy-key.wrapped.json` 與原設備設定檔，並以同一個目錄重開現有安裝。啟動時會顯示專案與目前 `currentCut`。手動服務以原部署的 Gateway 核對本次 DPoP 與 MFA 會話，並逐次核對獨立設備目錄。

## 建立快照與重查回覆

用剛核對過的 `currentCut` 代入下例。新本機程序先解鎖日常設定檔，以本機測試 Owner 碼、MFA 碼經 Gateway 登入。程序顯示本次 Vault、切點與操作 ID，Owner 同意範圍後，再輸入本次 Master Password。若來源在準備後發生變更，先重新檢視切點再以新的操作 ID 確認。預設確認壽命為 60 秒。

```powershell
$cut = 1
python -B "$tool/owner.py" backup "$deploy" "$profile" "$policy/policy-key.wrapped.json" "$backup" --cut $cut
```

若提交後失去回覆，利用先前顯示的操作 ID 和原切點查詢。已接受的操作若因目的端暫時不齊備而尚未產出，查詢會以原切點繼續，並驗回同一個產物。已完成的結果直接返回。再次提交已消耗的確認會被拒絕。

```powershell
$operation = '<第一次顯示的 UUID>'
python -B "$tool/owner.py" status "$deploy" "$profile" "$policy/policy-key.wrapped.json" "$backup" --cut $cut --operation $operation
```

手動快照保存在該 Compose 專案的 `manual-state` 卷內，路徑為 `/state/snapshots/<操作 ID>`。快照含該切點以前的已簽署版本、切點 0 與核准切點、每個引用物件、已包裝金鑰與目的端公鑰。附檔及項目維持客戶端密文。可從本機控制面將該資料夾複製到一個新的私有目錄，再交 SP06-03A 的授權唯讀端驗證。請使用原先部署釘選的目的端公鑰及簽署切點摘要。

```powershell
$project = (Get-Content -Raw $backup | ConvertFrom-Json).project
$cid = docker --context default ps -q --filter "label=com.docker.compose.project=$project" --filter 'label=com.docker.compose.service=manual'
docker --context default cp "${cid}:/state/snapshots/$operation" "D:/Kagishiro/snapshot-$operation"
```

排程沿用 SP06-02 讀取來源密文、向目的端追加與維持保留期的角色。排程容器可以接達受限的 schedule socket；Owner 通道及手動快照卷僅提供給配置指定的角色。手動服務稽核只記錄角色、動作、操作 ID、結果及時間。排程切點與觸發來源可查 `snapshot` 服務紀錄及 `checkpoint.py policy`。本卡驗證排程對永久刪除與匯出要求的拒絕，Owner 端對應的業務執行分別屬 SP06-08、09。

## 重跑本卡

```powershell
python -B "$tool/acceptance.py" .trial/sp06-07/fresh-check .trial/sp06-07/fresh-check.json
```

每次指定新的輸出位置。驗收器只載入已釘選的本機映像，建立獨立專案，結束後清理該專案服務及測試卷。它在中斷回覆後重建服務，比對清冊、檢查拒絕及憑證留痕，再關閉 Owner 入口與原組件驗排程及隔離讀回。合成密碼、私鑰與可重用簽署材料不納入證據。[逐條 AC 報告](../../../../docs/reports/sp06-07/README.md)
