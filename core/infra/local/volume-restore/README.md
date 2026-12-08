# 本機 Rancher 資料卷還原與切換

適用於仍持有原授權設備設定檔與 Master Password 的單一 Owner。還原來源為 SP06-02 獨立目的卷的已簽署切點。SP06-01 的 continuity 卷保存部署信任與寫入權，registry 卷保存目前設備目錄和主庫已提交的版本摘要。這兩個卷和獨立備份是本情境的前置條件。[原 Story 與 AC](../../../../docs/stories/sprint-06/sp06-03b.md)

## 災前準備

1. 啟動現有 SP06-01 本機部署。先完成 SP06-02 安裝、讀回及 signer 綁定。記下部署、Vault、source ID、首次建立時核對過的備份 signer 與原已授權設備公鑰指紋。常駐 backend 持有同一工程 continuity 卷上的獨占 lease；重建與重啟均核對允許啟動的來源卷。registry 以 SQLite 同一筆主庫／設備目錄交易保留每次提交的 seq、item、version、operation、原設備與密文摘要。Owner 可在原主庫已完全卸載時區分切點 2 與曾提交第 3 版。
2. 使用原部署的資料夾與原備份設定，選一個未使用的替代 named volume 名。下例的路徑、指紋與切點請代入自己部署的值。原設定檔及本機加密設備 profile 由 Owner 保留。

   ```powershell
   $tool = 'core/infra/local/volume-restore/recover.py'
   $ownerArgs = @('D:/Kagishiro/installation', 'D:/Kagishiro/backup.json',
                  '--owner', '<原設備公鑰指紋>', '--volume', 'kg-owner-recovered-01', '--cut', '2')
   $archive = 'D:/Kagishiro/archive-cut-2'
   python -B $tool prepare @ownerArgs
   python -B $tool export @ownerArgs --archive $archive
   ```

   `prepare` 在已初始化的來源讀取註冊綁定與原部署的 TLS／回執金鑰，保存在受控的 continuity 卷。保留的 SQLite 範本只含部署／註冊所需資料和配對的公鑰，沒有 item 資料列，Vault 封套欄為空。相同設定可再次核對。設備登錄狀態及撤銷由獨立的即時 registry 判定。請將該卷的管理權限限於 Owner。初版固定一份災前註冊綁定，註冊／金鑰世代發生變更時需重新規劃和驗證保留材料。災時輸出的封套實際由目的端驗簽、核對摘要後取回。

## 預覽、確認與啟用

1. 執行 `fence` 停止原 stack、移除 SP06-02 會掛載主庫的 worker 與 snapshot，核對已無運行或停止中的容器掛載原卷，然後撤下原卷的寫入權。它會保留原卷內容、獨立目的端和設備授權。
2. `preview` 只掛載備份、獨立信任與當前設備目錄。核對原固定 signer、部署、Vault、切點與版本鏈，對每個密文、封套及附件驗簽／雜湊，並與獨立已提交版本歷史比對。Owner 應檢視部署、Vault、各 item 可取回版本、最後已知提交版與擬用卷，再確認預覽的完整 SHA-256。

   ```powershell
   python -B $tool fence @ownerArgs
   python -B $tool preview @ownerArgs --archive $archive
   python -B $tool restore @ownerArgs --archive $archive --confirm '<預覽回傳的 confirmSha256>'
   ```

3. 首次 restore 要求空白替代卷，將每版交易、原 operation／設備、附件物件及封套寫入 staging，逐筆比對安裝好的內容，核對 live registry 與歷史後才提交切換。切點比最新提交版落後時，替代入口只能讀。用原合法設備及原主密碼經 Gateway 重新登入並讀回。該案例保留唯讀，避免產生兩個相異的 v3。
4. 當來源最後已提交版本與切點一致，還原後可依 SP06-01 的正常流程接續寫入。先以新備份配置把 SP06-02 的原目的卷、signer 與邏輯來源綁到替代卷。重新安裝會用 reader 核對原來源的同一段歷史。資料寫入後可再次 export 到新目錄，經原已授權設備及獨立 03A 讀者驗真。

   ```powershell
   python -B $tool rebind-backup @ownerArgs --new-backup 'D:/Kagishiro/backup-after-restore.json'
   ```

5. 若在 restore 階段中斷，依同一份預覽、同一個卷與確認摘要重跑。尚未提交的暫存資料留在新卷，沒有對外入口。若切換權已落盤但主機尚未更新部署設定，重跑會驗明已完成的卷和確認摘要，接續啟用。若授權、切點或歷史已不同，先重新核實狀態。停下原因可從指令非零退出碼與診斷取得。

## 重跑單卡驗收

從儲存庫根目錄執行以下兩輪。需要已載入試用映像的本機 Rancher Desktop Moby、Python 的 cryptography 與 PyJWT、可執行原讀者 ES modules 的 Node。請提供不存在的工作目錄與證據檔名。

```powershell
python -B core/infra/local/volume-restore/acceptance.py .trial/sp06-03b/review-complete .trial/sp06-03b/review-complete.json --case complete
python -B core/infra/local/volume-restore/acceptance.py .trial/sp06-03b/review-gap .trial/sp06-03b/review-gap.json --case gap
```

每輪自建專屬 Compose 專案、回環埠、原卷、替代卷及合成 Owner。資料寫入和讀回走 HTTPS Gateway。固定歷史的附件在啟動備份前經 SP04 的合成版本材料格式加入來源；讀者使用設備挑戰、grant 與 finish 完成逐版驗真。驗收結束會關閉測試服務，保留原卷和替代卷。資料與加密設定檔留在忽略追蹤的本機工作目錄。VPS 替代主機、所有設備遺失及跨主機防雙寫須另取證。[驗收報告](../../../../docs/reports/sp06-03b/README.md)
