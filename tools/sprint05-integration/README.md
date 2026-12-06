# SP05-INT 本機雙瀏覽器驗收

使用 Windows、Rancher Desktop 的本機 Docker context、已快取的 SP04 映像、已安裝的 Chrome 與 Firefox，以及既有的 Python、Node 與 Go 離線工具鏈。Rancher 必須能掛載這個 checkout。請從儲存庫根目錄執行，一次跑一輪，為每輪指定新的證據檔名。

```powershell
python -B tools/sprint05-integration/run.py --owner chrome --reviewer primary --output .test-results/sp05-int/chrome.json
python -B tools/sprint05-integration/run.py --owner firefox --reviewer independent --output .test-results/sp05-int/firefox.json
```

每輪會比對本機映像的完整 SHA-256，建立唯一的 Compose 專案，確認啟動前沒有專案卷，並為甲、乙與負向對照候選設備各建立乾淨設定檔。只有 Gateway 發布一個隨機的 loopback HTTPS 埠。Chrome 信任本輪伺服器的 SPKI，Firefox 只在暫時設定檔信任本輪部署的 CA。Go 以離線模組快取編譯，Compose 使用 `pull_policy: never`。

1. 甲完成首台設備註冊並寫入 v1。以本機 SMS 與 Email 收件器、兩台設備上的配對頁及交付頁測試拒絕與成功路徑。乙的日常驗證公鑰按部署管理端顯示的指紋綁定，重新登入後再測。
2. 各瀏覽器以自己的設備金鑰和會話從 v1 準備不同內容並同時送出。核對唯一 v2、版本備份事件、兩端顯示欄位及密碼交付。暫停後端和備份 worker，由沒有主庫掛載的災時讀者驗證檔案備份的簽章、固定版本、密文摘要與設備當前權限，再由乙用原主密碼解密。
3. 在同一對設備操作三種日常檔位，核對主密碼、全新 MFA、兩項 24 小時邊界、設備間隔離，以及顯示、複製和填寫的收件端。權威時間及開機變化可由私有測試控制調整。測試結束恢復即時時鐘。真正的 OS 開機與睡眠喚醒另列待驗。
4. 讓乙在兩個瀏覽器分頁保有有效的會話，安排已發出的讀寫及配對批准停在權威檢查前。甲在管理 Portal 選擇要撤銷的設備，以甲的真實設備金鑰簽署該操作。逐條重試並查看同一事件的五條保護路徑。
5. 災時測試由驅動程式把瀏覽器簽好的目標及 DPoP 證明傳至獨立容器的私有 Unix socket，再把實際回應交回原瀏覽器。讀者只有備份讀取憑據及設備目錄的唯讀掛載。它在確認撤銷並拒絕讀取後才記錄觀測。Portal 列表核對這份觀測的事件、序號、設備及路徑。保存 Portal 畫面、兩個角色的收件摘要與權威順序。
6. 讀取輸出 JSON 的 `finished`、`cleaned`、各 AC 區塊和同目錄的 Portal 畫面。`cleaned` 單獨出現表示測試環境已回收。若遇到中斷，檔案保留當時取得的資料，重跑要給新檔名。合成主密碼、驗證碼、可用權杖及設備私鑰不列入報告。

瀏覽器由 CDP 或 WebDriver BiDi 自動操作。配對、編輯、檔位和 Portal 使用真實頁面。並行操作、雙分頁權杖重試及災時私有 socket 使用測試驅動；欄位比對保留 SHA-256。測試只移除這次新建的專案卷與暫時瀏覽器設定檔。
