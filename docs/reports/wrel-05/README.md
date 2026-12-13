# WREL-05　中斷續裝、重裝與保留資料

**3 SP · Windows 本機里程碑 · 2026-12-11**

**Story 內容。** 已存入 item 的 Owner 可以修復或重建程式，也能解除安裝並明確知道自己的資料保存在哪裡。[核准的 story card](../../windows-local-preview-release-plan.md#wrel-05中斷續裝重裝與保留資料)

**三條 AC 在本機工程驗收均通過，Owner 已於 2026-12-13 接受報告，原待驗項保留。** 主輪在同一 Windows 11 x64（build 26100）、Rancher Desktop 的 Moby 29.1.3、Docker Compose 5.0.1 與 Chrome 158.0.8127.108 上完成。

驗收使用同一 Windows 使用者、本機 Rancher Desktop 與兩個獨立的合成 Chrome 設定檔。一個設定檔代表已註冊設備，另一個代表日常瀏覽器，用來核對安裝器的影響範圍。主庫、異構備份和作為對照的 Rancher 專案各有獨立名稱。逐欄對照值以 SHA-256 保存。

候選為 `0.1.0-preview.2` 的 r2。正常 Chrome 的原生選擇資料夾視窗負責持久載入插件，之後關閉程序並從同一設定檔開啟真 Chrome 執行自動讀寫。Windows 維護入口使用 WinForms。套件、發布者憑證及 Manifest 的 SHA-256 可與同批記錄交叉核對。[同批成品核對](../wrel-04/release/r2/package-check.json)

## AC01　中斷後續裝與同版重裝

> 在載入映像後中斷安裝，再從同一 EXE 重試。對完成首機註冊的部署另做一次同版重裝。各輪都辨認原專案，沒有重複卷、設備、Vault 或已提交的 item。附中斷點及重試前後的識別。

**通過。** EXE 完成包內映像載入、核對引擎內的 SHA-256 並落盤回執後，測試終止該次 Windows job 內的安裝器與全部子行程，退出碼為 172。當時已預約 `kg-win-e004809c4ecf`，尚無部署配置、容器或卷。同一 EXE 續裝後辨認原專案，建立來源 5 個、備份 4 個服務。以原生選檔載入插件、完成首機註冊，新增同一 item 的 v1 並更新為 v2。第二次執行同版安裝後，9 個容器 ID 及 14 個卷的名稱、角色與建立時間都相同。主庫前後各有一台 active 設備、一個 Vault、一個 item 與兩筆相同的已提交版本識別。[中斷點](evidence/final/interruption.json) · [續裝清冊與環境](evidence/final/restarted.json) · [同版重裝前後與兩次提交](evidence/final/repair.json)

## AC02　保留資料重建後線上讀回 v2

> 寫入 v1 並改為 v2，完整退出 Chrome，從保留資料入口重建容器後以原設備與密碼讀取。服務容器 ID 已更換，卷、部署、設備、Vault、item ID 不變，線上讀回 v2 的完整欄位。附重建前後清冊與讀取回執。

**通過。** 提交 v2 後，向 Chrome 發出正常關閉要求並等待該瀏覽器程序退出。透過發行 EXE 的「保留資料重建」按鈕重建，來源 5/5、備份 4/4 的容器 ID 均已更換，14/14 個卷的名稱、角色與建立時間相同。原部署、Vault、active 設備及 item ID 均一致。在同一設定檔重新啟動 Chrome 158.0.8127.108，插件查驗部署後使用原 Master Password 解鎖，重新取得 v2。網路記錄有 3 筆指向該 item 的 `GET …/record`。標題、帳戶、密碼、網站、備註、自訂欄位、版本識別與密文摘要均符合提交時的回執與預先保存的答案。[欄位答案摘要](evidence/final/oracle.json) · [重建前後清冊與線上讀取回執](evidence/final/rebuild.json)

## AC03　預設解除安裝並以原信任讀回

> 執行預設解除安裝，畫面事先列明程式、資料卷、本機私有部署材料、專用設定檔及 CA 的保留／移除範圍。以原 Windows 使用者及同版本重新安裝、重新核對必要信任後，可用原設備與密碼讀回 v2，其他專案及個人 Chrome 設定檔可照常使用。附去敏狀態差異與讀回結果。

**通過。** 原使用者用同一 EXE 重新安裝，重新以發布者指紋驗證同版插件 ZIP，得到原部署 CA 指紋。原 Chrome 設定檔自動載入插件，通過即時 TLS／部署核對後，由原設備用原 Master Password 解鎖。再次捕捉到 3 筆該 item 的線上 record GET，讀回版本 2、原 operation ID、密文與全部欄位摘要，後端仍只有 1 個 Vault、1 台 active 設備、1 筆 item 的 2 個版本。重新安裝後兩個獨立對照也通過。[重裝後的發行信任、服務清冊、資料庫與線上回執](evidence/final/reinstall.json)

主輪從原發行 EXE 的「解除安裝（保留資料）」按鈕進入。WinForms 在變更前顯示當次資料目錄、程式與容器的移除範圍，以及卷、私有部署材料、插件、設定檔、CA、離線快取及共用映像的保留範圍。預選為「否」。確認後 9 個容器降為 0，8 個來源卷與 6 個備份卷都在，安裝副本、專屬捷徑與該版執行目錄均已移除。8 份部署及插件文件的前後摘要一致。另一個 Rancher 專案以相同容器及啟動時間回應，代表個人用途的另一個合成 Chrome 設定檔也能重新開啟並讀回其原有的測試標記。[對話框文字、保留清冊與對照環境](evidence/final/uninstall.json)

另以測試部署上的已安裝 EXE（其捷徑的目標）按同一按鈕。Windows 將同一套件載入記憶體，待原視窗退出後才執行解除安裝，實際移除正在使用的安裝副本、捷徑與執行目錄。[已安裝入口的實測](evidence/final/handoff.json) · [該次測試部署](evidence/r2/restarted.json)

獨立重跑使用全新的 `kg-win-65367a634fbd`、另一組卷、設備、Vault、item 和欄位答案。解除安裝再重裝後，先以 headless Chrome 讀回，再完整退出，改以**正常有視窗的 Chrome** 啟動同一已授權設定檔。兩次均使用原密碼，捕捉到同一 item 的線上讀取。有視窗的這次也觀察到 3 筆 record GET，版本 2、五個標準欄位及自訂欄位的比對全部一致。[獨立中斷點](evidence/repeat/interruption.json) · [預存欄位摘要](evidence/repeat/oracle.json) · [重裝後 headless 回執](evidence/repeat/reinstall.json) · [正常有視窗 Chrome 回執](evidence/repeat/headed-reopen.json)

## 證據範圍與試跑差異

- 主輪的 WinForms 重建、卸載及正常 Chrome 原生選擇資料夾均為程式驅動實際視窗。逐欄比對則在同一專用設定檔的真 Chrome headless 程序內執行。日常個人設定檔和其他專案的證據使用兩個隔離替身，實際使用中的個人資料未參與。
- 初次試跑使用 DevTools 暫載插件，Chrome 重啟後未自動載入，因此重啟後的驗收改由正常 Chrome 原生選擇資料夾持久安裝。一次以有視窗 Chrome 執行首機授權的試跑已送出 `/first/start`，90 秒內未取得表單回執，原因尚未確認。[兩次試跑觀察](evidence/early-attempts.json)
- 乾淨 Windows 主機、實體斷網與 Owner 親手確認延續已接受的第一批待驗範圍。

## 重跑條件

準備獨立測試用的 Windows x64、已就緒的 Rancher Desktop Moby、Chrome、宿主 Python 與 Node。後兩者供工程驅動蒐證。以兩個從未使用過的專屬路徑取代範例中的 trial 與 evidence 目錄。驅動會實際中斷該測試 EXE 的行程樹，並對自建的測試部署執行解除安裝。[驗收驅動](../../../core/infra/local/windows-preview/check_maintenance.py)

```powershell
python -B core/infra/local/windows-preview/check_maintenance.py all .trial/wrel-wave2/r2 .trial/wrel05-review .trial/wrel05-review/evidence --pin .trial/wrel03-owner/trusted-pin.txt
```
