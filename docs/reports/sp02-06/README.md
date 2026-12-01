# SP02-06 驗收報告｜在驗證端分別核對 DPoP 與獨立設備證明

**兩條 AC 本地實測通過，待 Owner 審閱。** 兩案各跑 12 次讀取，合計 6 次交付預期合成密文，18 次拒絕。18 次拒絕的後端密文交付與客戶端收件皆為 0。另用 16 組固定輸入核對 OIDC 登入與 DPoP 證明判據。[首輪](./run-01.json) · [複驗逐案結果](./run-02.json)

## Story 在做什麼

**3 SP。** 後端授權設計者要確認，同一 Owner 的兩台合法設備各自只能使用綁定自己的會話，Gateway 能指出核驗設備證明的位置，後端也能獨立拒絕過期狀態、錯誤交接與無權讀取的物件。實作包含一個合成身分簽發端、兩個真正監聽 IPv4 回環的 HTTPS 端點（Gateway 和後端）、兩台合成設備，以及一個固定的密文讀取操作。對應 D04-01／03／04／06、F03、F08–F10、S01、S03、信任邊界 B2–B5、證據 E03。[Story 與 AC 原文](../../sprint-02-stories.md) · [D04 檢查清單](../../d04-stage3-identity-device-proof-test-checklist.md)

| 驗收輪次 | 驗收人、時間（新加坡） | 環境與版本 |
| --- | --- | --- |
| 首輪 | Codex，2026-12-01 21:59:41 | Windows 11 build 26100、Python 3.12.10、PyJWT 2.13.0、cryptography 48.0.0、OpenSSL 3.0.16。兩種登入與讀取皆觀測到 TLS 1.3。 |
| 複驗 | Codex，2026-12-01 22:00:43–44 | 重建根 CA、簽發及設備金鑰、TLS listener 和會話。24 個讀取案例得到相同判定。這輪也逐項核對 16 個協議輸入，以及 SP02-01 公布的獨立向量摘要。 |

## AC01　兩種合法受保護讀取

> 各候選跑一筆合法受保護讀取。A 核對簽發端實際提供的設備綁定及本次 DPoP、方法、外部 URI 和權杖關聯。B 在 TLS 終止點取得已驗設備身分，再與登入交易的設備公鑰相符。後端核對受信交接、部署／Owner、會話／MFA、當前設備及物件授權；合法讀取各得指定合成版本。

**通過。** 固定讀取的是 SP02-01 的 A 案日常密文包裝，讓 A、B **設備證明**作用於同一物件。兩台設備在兩案中均能讀到 Vault `vault-fixture` 的 P3 第 2 版，各案在拒絕輪後恢復合法輸入也各成功一次。收件端實際核對整個 envelope 的規範 JSON 摘要 `4971dd3b41d7835c3b2d6a6bb7e69628a8fe88598e8f6026f63628809a333ac5`。起測前另比對來源檔與 SP02-01 公布的 SHA-256 `8db46f7fcfacdde14029609b269111e26bce3ca305627aaa06a4b5937185505d`。[固定密文](../sp02-01/run-01/vectors/A-L-daily.json) · [SP02-01 原始摘要](../sp02-01/run-01/evidence.json) · [本輪逐跳結果](./run-02.json)

| 實際核驗位置 | A · DPoP | B · 逐設備 mTLS |
| --- | --- | --- |
| 合成 OIDC 簽發端／登入 | 受控簽發端以 ES256 簽出測試 ID Token。登入端核對簽章、類型、固定 issuer、客戶端 audience、Owner、nonce、期限及 MFA 完成事件，把此會話與已登記設備鍵綁定。 | 使用相同登入判據，受信交易事先綁到指定設備憑證的公鑰。兩台設備由同一個本輪 CA 核發不同的葉憑證。 |
| `POST /token` 的簽發結果 | 實際驗證設備在該端點的 DPoP，核對登入綁定後回 `token_type=DPoP`。給資料 API 的 Access Token 帶與設備相符的 `cnf.jkt`。 | OpenSSL 核對設備的 TLS peer 憑證，簽發端確認公鑰跟該登入交易相同才回普通 Bearer 類型的 Access Token。B 的必要綁定保存在伺服端會話，每次取用仍須相符的 mTLS 私鑰。這輪沒有簽發帶 RFC 8705 憑證指紋的 Access Token。 |
| Gateway 收到 `GET /item` | 核對 Access Token 的簽章、issuer、API audience、類型及範圍。驗當次 DPoP 的 `typ`、ES256 簽章、公鑰指紋、`htm`、配置中的外部 `htu`、`iat`、一次性的 `jti` 與 Access Token 雜湊 `ath`。本地配置使用 60 秒證明視窗，未啟用選用的 server nonce。 | Gateway 是實際 TLS 終止端。從 OpenSSL 已驗連線取葉憑證，由其公鑰算設備指紋，與該 Access Token 指向的會話綁定比較。只帶 Bearer 的本地請求遭拒，操作代號 `B-missing-proof`。使用者自述的 HTTP 憑證欄位未參與判定。 |
| Gateway → 後端 | 兩案均經另一條 HTTPS 連線。Gateway 簽署 10 秒、一次性、只給這個後端的交接，綁定操作代號、設備、Token 雜湊、方法、Vault 和物件。 | 後端先驗 Gateway 的專用簽章，再獨立驗簽發端的 Access Token。它核對部署／Owner、當前會話、MFA、設備登錄及該 Owner 的物件 ACL，全部通過才回密文。 |

證據 JSON 的 `issuance` 保存四筆簽發結果及公鑰指紋，`tokenEndpointTLS` 保存 TLS 觀測。`cases[].events` 串起 TLS、Gateway、後端與實際收件結果。`protocolChecks` 包含錯 issuer、audience、權杖類型、簽章、nonce、Owner、缺 MFA，以及 DPoP 錯方法、URI、權杖雜湊、時限、重複證明、錯簽章與類型。[本輪證據](./run-02.json) · [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3) · [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705.html#section-3)

## AC02　錯設備、缺證明、過期及非受信交接

> 逐案只變更一項，核對有效會話配錯設備、缺設備證明、過期會話／MFA、非受信交接。各輪均有具名拒絕點，密文交付為 0，版本不變。若受測實作只能接受 Bearer，或只看到客戶端自述的憑證，記該配置證據不足。

**通過。** 每案對照同一 Owner、部署、P3 v2 和甲設備有效會話。表中每列在 A、B 各執行一次，每次後端與客戶端密文計數皆為 0，狀態仍為 P3 v2，完整密文摘要與之前一致。A、B 各有甲、乙正常讀取及最後復驗成功作對照。[24 個案例、首個拒絕點及收件計數](./run-02.json)

| 一次變更的輸入 | A 實測首個拒絕點 | B 實測首個拒絕點 |
| --- | --- | --- |
| 甲的有效會話配乙的設備證明，乙自身已獲授權 | Gateway · `session-device-binding` | Gateway · `session-device-binding` |
| 甲提供有效 Access Token，缺設備證明 | Gateway · `missing-device-proof` | Gateway · `missing-mtls-peer` |
| 會話恰達期限 | Gateway · `expired-session` | Gateway · `expired-session` |
| 日常 MFA 恰達期限 | Gateway · `expired-mfa` | Gateway · `expired-mfa` |
| 保留所有正確的交接欄位，只換成非受信簽章金鑰 | 後端 · `untrusted-gateway-handoff` | 後端 · `untrusted-gateway-handoff` |
| 合法簽署交接後才把會話設到截止 | 後端 · `expired-session` | 後端 · `expired-session` |
| 合法簽署交接後才把 MFA 設到截止 | 後端 · `expired-mfa` | 後端 · `expired-mfa` |
| 撤回該 Owner 對 P3 的物件讀權 | 後端 · `object-not-authorized` | 後端 · `object-not-authorized` |
| 當前設備已從有效登錄中移除 | Gateway · `inactive-device` | Gateway · `inactive-device` |

## 重跑與適用範圍

主驗收者另以本機回環連線執行最終版本，24 筆讀取中有 6 筆交付及 18 筆拒絕。逐筆比對留存證據，所有拒絕的後端交付與客戶端收件均為 0，物件版本皆維持 2。

從 repo 根目錄執行。環境需要 Python 3.12、本地 TLS 回環連線權限及下列兩個已鎖版本的套件。`--output` 可以省略，指定時使用新檔名以保留原輪。[依賴版本](../../../core/auth/device-proof-lab/requirements.txt) · [驗收入口](../../../core/auth/device-proof-lab/exercise.py) · [讀取與授權程式](../../../core/auth/device-proof-lab/device_stack.py) · [協議判據](../../../core/auth/device-proof-lab/protocol.py)

```powershell
python -B core/auth/device-proof-lab/exercise.py --output docs/reports/sp02-06/run-owner-01.json
```

成功輸出包含 `AC01=pass`、`AC02=pass`、24 筆讀取、6 筆交付、18 筆拒絕。兩個端點只監聽 127.0.0.1。測試關閉時回收監聽器；載入測試憑證時，私鑰只短暫以加密 PEM 存於臨時檔，載入後即刪除，作業系統信任庫未變動。保存的證據只有公開指紋、測試別名、判定、版本及摘要。

本輪的 OIDC 登入／MFA 完成事件由受控本地簽發端提供，未連外部 IdP、執行互動式 PKCE 登入或傳送真實簡訊／Email。兩個 listener 與權威登錄在同一程序中，由不同簽章金鑰及不同 API 區隔。瀏覽器逐設定檔保管與選用 mTLS 憑證、登入續期、分散式重放狀態、部署後網路隔離，均需另行驗收。D04 候選保留待決。
