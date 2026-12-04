# SP04-01 驗收報告｜在 Rancher Desktop 啟動可持久保存的後端

**3 SP · 三條 AC 本地通過 · Owner 已於 2026-12-05 接受。** 這張 Story 讓單一 Owner 在自己的 Windows 主機啟動 HTTPS Portal、經本地測試身分與 MFA 註冊首機，再保留原資料卷重建後端，以原設備讀回同一份密文。交付物包含 Compose 配置、離線映像建置工具、持久後端與一份實際可執行的啟停指引。驗收以 SP03 首機及受保護讀取路徑搭配合成帳密，設備私鑰由容器外的單卡驗收客戶端持有。[原 Story Card](../../stories/sprint-04/sp04-01.md) · [操作指引](../../../core/infra/local/rancher/README.md)

## AC01　由空白部署完成第一次核准

> 從空白專案與空資料卷依文件啟動後，取得可用的 HTTPS Portal 網址與部署識別。由獨立於 Portal 的本地管理輸出核對部署，經測試 Owner 登入及 MFA 完成一次首機註冊。健康檢查可辨識就緒，啟動輸出不含解密秘密或長效登入憑證。

**預期**　部署產生獨立身分與信任資料。由管理端的信任錨建立 TLS 連線並核對 Portal，合法的 Owner 與設備才可完成首機提交。

**實測通過。** 正式輪啟動前讀回同名專案的卷數為零。兩個容器的健康狀態均為 `healthy`。從容器私有控制面取回部署識別 `local-a26b95738b19d1aedfb4d512`、公開 CA 與摘要，使用該 CA 驗證 `https://127.0.0.1:51972`。Portal 顯示相同的部署識別。缺少 MFA 的登入回 403，換發兩項短效測試材料後登入成功。管理端核對設備公鑰並批准，客戶端以設備私鑰簽署本次提交，Owner、Vault、設備及授權消耗的持久計數由全零變成全一。

紀錄中的 `startup` 是後端實際的唯一啟動日誌，只有就緒狀態、部署識別、入口網址及 CA SHA-256。核對 `trust`、`login`、`initialState` 與 `before.linked` 可從管理輸出追到唯一首機。[正式原始資料](run-01.json) · [身分及提交元件](../../../core/infra/local/rancher/runtime.py)

## AC02　只經回環入口取回受保護密文

> 記錄實際容器與主機監聽埠。只有核准入口對本機回環位址開放，後端、資料庫與管理控制面沒有額外的主機公開埠。合法設備能由入口讀取合成密文。停止入口後，再走同一讀取路徑，密文收件為零。

**預期**　容器的埠映射與 Windows 實際 TCP 表吻合。停止入口後，即使持有先前準備好的合法請求，客戶端也收不到密文。

**實測通過。** Windows 監聽位址為 `127.0.0.1:51972`，Docker 唯一映射為相同位址至 gateway 的 8443/tcp。backend 使用 `none` 網路命名空間，公開埠為零。入口只讀掛載 TLS socket 所在卷，資料與控制 socket 均留在 backend。原設備經 DPoP、現行會話及後端設備挑戰讀回 903 bytes，HTTP 200，逐位元組與客戶端提交的合成密文一致。

另準備有效的下一個讀取請求，停止 gateway 後，再向原網址讀取。客戶端收到 `ConnectionRefusedError`，密文收件為零，同時 backend 原容器仍在執行。核對 `windowsListeners`、`initialTopology`、`positiveRead`、`gatewayStopped`。[正式原始資料](run-01.json) · [容器部署配置](../../../core/infra/local/rancher/compose.yaml)

## AC03　以原卷重建容器後讀回同一筆

> 記錄已提交的 Vault 識別、設備指紋與密文摘要。依文件停止並重建容器，保留原卷，再以原設備登入。部署識別、Vault、設備與密文摘要均相符，首機數仍為一。文件標出一般啟停如何保留資料。

**預期**　重新建立的兩個容器均有新的容器 ID，資料卷、部署信任及首機提交仍有效。重新登入後的讀取使用原設備金鑰。

**實測通過。** 正式輪執行 `docker compose down` 與 `up -d --wait`。gateway 容器由 `0e46be29b215` 變成 `cb85b869a10a`，backend 由 `cc375eeea15c` 變成 `fb1393646bd2`。掛回原卷後，獨立管理輸出的網址、部署識別與 CA bytes 均一致。捨棄原客戶端會話，以原設備重新登入及完成測試 MFA 後，讀回 903 bytes。前後 Vault 識別為 `vault-fixture`、設備指紋為 `vdTDq8JqwBExE-wkrBaZ7h81ddO0Kpgpb2AY9kHdTD4`、密文 SHA-256 為 `e852f8d5485df27272bdf4ebf79c26258c786c64b41b41a897d753817b967d96`。首機數仍為一。

比對 `before`、`after`、`initialTopology`、`recreatedTopology`、`freshLogin`、`afterRead`。重建完成並確認讀回內容後，驗收器才移除該輪新建的專案與卷，記錄 `cleaned: true`。一般 Owner 啟停使用保留卷的步驟。[正式原始資料](run-01.json) · [日常啟停與重建](../../../core/infra/local/rancher/README.md)

## 環境、重跑與適用範圍

另一位驗收者在同一主機按照操作指引，以相同映像與程式重新建立專案 `kgsp04-08027cb34bd2`，於 2026-12-03 01:09 新加坡時間完成。兩輪的程式摘要相同，部署識別、CA、設備鍵、密文與容器 ID 均為各輪獨立生成。[獨立輪逐項原始紀錄](reviewer-01.json)

| AC | 獨立重跑結果 | 可核對的 JSON 欄位 |
| --- | --- | --- |
| AC01 通過 | 空卷啟動後核對部署 `local-9f62ea9bca0a7b77a4966cf0`。無 MFA 回 403，兩項核驗成功後首機數由 0 變 1。 | `trust`、`startup`、`initialState`、`login`、`before` |
| AC02 通過 | Windows 只在 `127.0.0.1:56707` 監聽。原設備讀取 HTTP 200、903 bytes。停入口時 backend 繼續運行，密文收件為 0。 | `windowsListeners`、`initialTopology`、`positiveRead`、`gatewayStopped` |
| AC03 通過 | 兩個容器均取得新 ID，保留原卷。原設備重新登入，讀回相同 903 bytes，SHA-256 為 `e51995f0ead68a6074dce25b6d64b63e92ef1ee5eeb94510e00eaa120c50ecc1`。兩份持久觀測相等。 | `recreatedTopology`、`freshLogin`、`after`、`afterRead`、`cleaned` |

正式輪為 2026-12-03 01:06–01:07 新加坡時間。Windows build 26100、Rancher Desktop rdctl 1.22.3、Moby 29.1.3、Compose 5.0.1。主機使用 Python 3.12.10、cryptography 48.0.0、PyJWT 2.13.0。容器從本機 Ubuntu WSL 的 Python 3.14.4、cryptography 46.0.5、PyJWT 2.10.1、必要模組與共享庫匯入。建置輸入內容清冊 SHA-256 為 `14d773d64d1959b42793d9220834e2b42cb1f2defb3eebe4304defa283f217be`，映像 ID 為 `sha256:ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b`。重跑方法與新檔名範例見操作指引。輸出 JSON 另記錄每個專案來源檔的 SHA-256。

本輪對應 F02、F03、F05、F06、S01，B3–B5，E02／E03／E04。本地管理者發出兩個短效測試值，Portal 驗收後由測試簽發端建立含 MFA 的已簽會話。入口測的是本機組態，簡訊、Email、外部 IdP 及外部備份另行驗證。SP04-02 的可編輯項目 API、SP04-03 的瀏覽器介面及 SP04-INT1 的跨卡操作，屬各自驗收範圍。[離線建置工具](../../../core/infra/local/rancher/build_image.py) · [單卡驗收器](../../../core/infra/local/rancher/verify.py)
