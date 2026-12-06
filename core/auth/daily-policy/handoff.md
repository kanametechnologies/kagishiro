# 本機逐次密碼交付與設備檔位切換

這個 SP05-04 配置將 SP05-03 的日常會話接到可信擴充頁。由儲存庫根目錄執行，選擇新輸出檔和空閒回環埠。每輪使用兩個全新瀏覽器設定檔、一套 Rancher Desktop Compose 專案與專屬資料卷。Firefox 輪先使用舊編輯器建立 v1，再升級同一設定檔。結束時清除該輪專案。

```powershell
node tools/daily-policy/handoff.mjs chrome chrome-handoff-new.json 19894
node tools/daily-policy/handoff.mjs firefox firefox-handoff-new.json 19895
```

## Owner 的操作

1. SP05-03 的 Rancher 服務加入 [controls.yaml](./controls.yaml) 最後一層覆蓋。本機試用與先前相同，公用 Gateway 只綁定回環埠，Owner 管理 Unix socket 留在後端容器。獨立建置對應 Chrome 與 Firefox 套件時執行 `python clients/shared/vault-editor/build.py <新目錄> --origin https://127.0.0.1:<埠> --integrated --daily-controls`。以原 Portal 在可信擴充頁解鎖並登入。
2. 拉取項目後，標題、網站及帳號可供編輯。逐次檔下，每次按「揭示密碼」或選擇本機複製／填寫收件端，須重新輸入 Master Password 並確認。切換項目或分頁會取消待交付操作。複製／填寫的收件端是隨包提供的測試頁，顯示各自實收次數。完整剪貼簿與網站表單另排 Sprint 07。
3. 選擇新的設備檔位，再按「變更本設備檔位」。逐次檔改成信任檔、兩種受信檔互換時，在可信頁重輸原密碼，再輸入為這次切換新產生的互動 MFA。原先設定在兩步都完成前仍有效。切回逐次檔可立即操作。實體 OS 證據不可得時，從開機檔改成另一信任檔前須先做新登入與日常 MFA，再於一分鐘內進行切換的重驗。
4. 本機測試 IdP 將這次切換的 Owner 與 MFA 碼投遞至私有 `policy-inbox`。這個合成收件器與原登入的 `codes` 都只能從部署後端的管理 socket 讀取。Owner 在可信頁確認目標檔位並輸入這次的兩個測試碼。對於重跑指引的 `kg-handoff-<16位十六進位>` 專案，可在另一個本地終端執行下列動作。`$project`、`$port` 和 `$device` 請填本輪部署與頁面顯示值。收件碼只在自己的測試終端查看。

```powershell
$image = 'kagishiro-sp04-local:ef40a320eef61e95'
@{device=$device} | ConvertTo-Json -Compress | python -B tools/daily-policy/stack.py $image $port $project policy-inbox
```

## 已有設備的升級

新首機在已核准的註冊挑戰上，以原設備私鑰簽署專用驗證公鑰。證明用私鑰在本地以 Master Password 和獨立用途的包裹保護。後端保存公鑰。每次挑戰重新核對設備、會話、檔位、項目、動作、收件目標及時限。

舊設備首次以此版本在原設定檔解鎖後，擴充頁會顯示該設備及候選公鑰的公開指紋。Owner 在其本機部署管理端核對兩者後執行一次升級授權。公用會話只能提交候選公鑰。管理端核准前，原 Vault 保留，逐次交付與放寬檔位均拒絕，已綁定的公鑰不能透過此入口更換。

```powershell
@{device=$device;fingerprint=$fingerprint} | ConvertTo-Json -Compress | python -B tools/daily-policy/stack.py $image $port $project policy-authorize-upgrade
```

管理端核准後，該設備的舊日常會話立即關閉。Owner 在升級版重新經 Portal 登入，回到可信頁輸入原主密碼。交換新會話前，部署要求擴充頁用專用金鑰簽署綁定本部署和本設備的一次性挑戰，舊版缺少這一步便無法取得新會話。這是本地協議相容性檢查。程式碼來源與平台認證仍由相應的發布及平台驗證涵蓋。

時鐘、開機狀態、隔離的對照設備及撤銷注入另受 `KAGISHIRO_DAILY_ACCEPTANCE=1` 限制。兩個 Owner 私有操作 `policy-inbox` 與 `policy-authorize-upgrade` 也能在關閉故障注入的本機試用配置使用。
