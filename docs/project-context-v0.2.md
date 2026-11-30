# Kagishiro — Project Context & Architecture Specification

**Document Version:** 0.2  
**Supersedes:** Project Context v0.1  
**Project Name:** Kagishiro  
**Japanese Name:** 鍵城（かぎしろ）  
**Organization:** Kaname  
**Project Category:** Password Management / Cybersecurity  
**Architecture:** Zero-Knowledge, BYOI, Cloud-native, Self-hosted  
**License:** Apache License 2.0（Apache-2.0，Owner 已確認）。§5 保留 v0.2 提案時的措辭，現行條款見[根目錄 LICENSE](../LICENSE)。<br>
**Project Status:** Requirement Analysis & Architecture Planning  
**Security Classification:** Security-critical Application  

---

# 1. Purpose of This Document

本文檔用於向 AI Agent、Architecture Designer、Software Engineer 及未來的項目貢獻者交接 Kagishiro 的完整項目上下文。

本文檔包含：

- Project Background
- Product Vision
- Business Model
- Functional Requirements
- Non-functional Requirements
- Security Constitution
- System Architecture
- Module Architecture
- Deployment Architecture
- Network Security Architecture
- Business Workflows
- Threat Model
- Security Acceptance Criteria
- Outstanding Architecture Decisions

本文檔完整取代此前的 Project Context v0.1。

當前階段僅要求理解和分析項目，不要求開始開發。

不得：

- 生成項目源代碼。
- 初始化 Repository。
- 建立工程骨架。
- 生成 IaC Templates。
- 建立 Database Schema。
- 執行基礎設施部署。
- 安裝第三方依賴。
- 擅自確定尚未完成安全審查的加密協議。
- 為了簡化開發而降低安全要求。

需要明確區分：

1. 已確定的產品需求。
2. 不可妥協的安全原則。
3. 當前建議的架構基線。
4. 候選技術選型。
5. 尚待驗證的架構決策。

本文檔所描述的安全能力均為設計目標，不代表已經完成實現、測試、安全審計或取得任何安全認證。

---

# 2. Project Background

目前主流密碼管理器，例如 1Password、Bitwarden Cloud 等，通常採用由服務提供商運營的集中式 SaaS Architecture。

用戶通過統一的身份驗證服務連接集中式 Backend，形成 Multi-tenant Architecture。

即使產品使用 Zero-Knowledge Encryption，集中式架構仍然存在以下共同攻擊面：

- Centralized Identity Infrastructure。
- Centralized User Registry。
- Centralized Vault Storage。
- Shared Production Infrastructure。
- Shared CI/CD Pipeline。
- Shared Software Distribution Channel。
- Enterprise Employee Identity。
- Cloud Administrator Privileges。

當服務提供商遭遇 Cyber Attack、Software Supply Chain Attack 或企業內部身份失陷時，可能同時影響大量用戶。

另一方面，部分 Self-hosted Software 和 AI Agent 項目的快速普及，也暴露出另一種安全問題：

- 用戶不了解 Network Security。
- 安裝程序默認公開服務端口。
- Backend 或 Management Interface 直接暴露於 Internet。
- Authentication 或 Authorization 配置不完整。
- 攻擊者可以通過 Internet-wide Scanning 批量發現部署實例。
- 服務返回過多技術信息。
- 開發商將安全配置責任轉嫁給普通用戶。

Kagishiro 必須從產品設計階段避免上述問題。

密碼管理器可能存儲用戶的銀行賬戶、電子郵箱、雲端管理員憑證及其他重要資產，因此不能採用普通開源工具常見的「先實現功能，後續再補安全」模式。

Kagishiro 的核心思想是：

**The developer provides the software. The user owns the infrastructure, data and cryptographic keys.**

---

# 3. Product Vision

## 3.1 Product Identity

**Kagishiro（鍵城）**

名稱來源：

- Kagi（鍵）：鑰匙。
- Shiro（城）：城堡。

寓意為保護用戶所有數字鑰匙及私人秘密的獨立安全城堡。

## 3.2 Product Slogan

Your Keys. Your Infrastructure. Your Control.

## 3.3 Product Description

An open-source, zero-knowledge password manager designed for user-owned infrastructure, with secure-by-default deployment, explicit device authorization, and no centralized vault.

## 3.4 Product Objectives

Kagishiro 應當讓用戶：

- 完全擁有自己的 Vault Data。
- 完全控制自己的解密密鑰。
- 選擇自己的基礎設施及部署環境。
- 不依賴開發商運營的中央 Backend。
- 不需要支付強制訂閱費。
- 通過自動化方式完成安全部署。
- 通過獨立授權的客戶端使用密碼。
- 在不同基礎設施之間遷移數據。
- 在開發商停止運營後仍然可以使用、維護及恢復自己的 Vault。

---

# 4. Product Architecture — BYOI

Kagishiro 採用 Bring Your Own Infrastructure（BYOI）架構。

BYOI 是此前 BYOC（Bring Your Own Cloud）模式的擴展。

用戶可以選擇使用公有雲 Managed Services，也可以使用私人 VPS、NAS 或物理設備。

## 4.1 Supported Infrastructure Categories

### Cloud-native Infrastructure

- Amazon Web Services。
- Microsoft Azure。
- Google Cloud Platform。
- 其他未來支持的 Cloud Provider。

### Self-hosted Infrastructure

- DigitalOcean VPS。
- Hetzner VPS。
- Contabo VPS。
- Vultr。
- Linode / Akamai Cloud。
- 其他 Linux VPS。

### User-owned Physical Infrastructure

- Synology NAS。
- QNAP NAS。
- 自組 NAS。
- Windows PC。
- macOS / Mac mini。
- Linux Server。
- Homelab。
- 私人數據中心。

### Kubernetes Infrastructure

- K3s。
- Kubernetes。
- Managed Kubernetes Cluster。
- Enterprise Kubernetes Infrastructure。

具體平台支持範圍必須經過兼容性及安全測試確認，不得僅憑支持 Docker 或 Kubernetes 就宣稱所有設備均受到正式支持。

## 4.2 Single-tenant Deployment

每套 Kagishiro Infra 應當被視為一個獨立 Deployment Instance。

MVP 主要支持：

- One Vault Owner。
- Multiple Authorized Devices。
- One Independent Deployment。
- Independent Vault Data。
- Independent Identity Configuration。
- Independent Device Registry。

不同 Deployment 之間不應存在運行時依賴。

暫時不支持集中式 SaaS Multi-tenancy、跨用戶 Vault Sharing 或 Enterprise Organization。

---

# 5. Business Model & Open Source Strategy

Kagishiro 是一個長期開源項目，不以強制營收為產品生存條件。

所有核心產品功能應免費提供。

以下組件均應開源：

- Cryptographic Core。
- Client SDK。
- Browser Extensions。
- Desktop Applications。
- Mobile Applications。
- Backend Services。
- Enrollment Portal。
- Network Integration Components。
- Infrastructure Templates。
- Docker Compose Deployment。
- Kubernetes Helm Charts。
- Marketplace Image Build Definitions。
- Deployment and Maintenance Tools。
- Protocol Specifications。
- Security Policies。
- Security Documentation。

## 5.1 License Strategy

建議使用 Apache License 2.0。

允許個人和企業在遵守 License 的前提下免費使用、修改、部署及商業使用 Kagishiro。

不得將基本安全能力設置為付費功能。

## 5.2 Revenue Model

潛在收入來源包括：

- 官方網站廣告。
- 開源社區贊助。
- 企業贊助。
- 企業技術支持。
- 定制部署及遷移服務。
- 企業級解決方案。
- OEM / White-label 合作。
- 商標授權。
- SLA 及其他商業服務合同。

如果採用 Apache License 2.0，普通企業已經具備開源協議授予的商用權利。

額外商業授權應針對額外權利、服務及保障，不應重新出售開源協議已經授予的權利。

## 5.3 Advertising Security Boundary

廣告僅允許出現在公共官方網站及適當的技術內容頁面。

以下組件禁止包含廣告 SDK、廣告 Tracking 或商業 Analytics：

- Browser Extension。
- Desktop Application。
- Mobile Application。
- Cryptographic Core。
- Vault Backend。
- Enrollment Portal。
- Network Gateway。
- Deployment Interface。
- Recovery Interface。

官方網站不得接收：

- User-owned Backend Endpoint。
- Deployment Identity。
- Device Identity。
- Vault Data。
- Master Password。
- Secret Key。
- Vault Encryption Key。
- Authentication Token。
- Recovery Material。

下載、部署和安全公告等安全敏感頁面應與廣告腳本隔離。

產品本身不得依賴廣告服務的可用性。

---

# 6. Security Constitution

Security Constitution 是 Kagishiro 最高優先級的工程治理規範。

所有 Requirements、Architecture Design、ADR、Implementation、Testing 和 Release Process 都必須遵循。

如果普通產品需求與 Security Constitution 發生衝突，必須優先保留安全要求，並將衝突提交架構決策，而不是自行降低安全級別。

## 6.1 Security Principles

### Secure by Design

安全必須是架構設計的前置條件。

不得將安全架構安排在功能開發完成之後。

### Secure by Default

普通用戶按照官方默認方式部署 Kagishiro，應當獲得符合已驗證安全基準的系統。

不得要求普通用戶自行理解複雜的 Firewall、IAM、TLS、Network Policy 或 Authentication Configuration 才能避免重大安全風險。

### Private by Default

Backend、Database、Management Interface 和其他內部服務默認不直接暴露於 Internet。

公網訪問只能通過經過安全設計及驗證的 Network Gateway，或經授權的 Private Network。

### Zero Trust

不因為請求來自內網、特定 IP Address、已登入帳戶或已知設備，就無條件授予 Vault Access。

### Defense in Depth

Network Security、User Authentication、Device Authorization 和 Cryptographic Protection 必須形成相互獨立的安全防線。

單一服務端控制失陷不應直接導致 Vault 明文洩露。

### Fail Closed

當身份、設備、TLS、完整性或必要安全配置驗證失敗時，應拒絕相應操作。

不得自動降級至不安全的通信方式或跳過安全驗證。

### Least Privilege

所有 Cloud Role、Runtime Identity、Container、Service Account、Client Permission 和 Network Access 都應遵循最小權限原則。

### No Security through Obscurity

不得依賴以下信息的秘密性維持主要安全機制：

- Backend Address。
- Port Number。
- API Path。
- Source Code。
- Protocol Specification。
- Encryption Algorithm。
- Database Schema。
- Infrastructure Template。

這些信息即使被攻擊者掌握，也不能因此直接取得 Vault 明文。

### Verifiable Security

所有安全聲明必須有可驗證的設計、測試或審計證據。

不得將使用某種加密算法、語言或第三方安全產品等同於整個系統已經安全。

## 6.2 Non-negotiable Rules

- Security cannot be deferred.
- Security cannot be optional.
- Security cannot depend on obscurity.
- Security cannot be sacrificed for convenience.
- Security cannot be restricted to paying users.
- Security claims must be supported by evidence.
- No production release without security verification.

## 6.3 Security Priority

項目優先級如下：

Security > Reliability > Data Ownership > Product Experience > Open Source Adoption > Monetization

如果資源有限，應縮小功能範圍，而不是降低必要的安全控制。

---

# 7. Product Scope & Client Strategy

Kagishiro 採用以下產品策略：

**Browser First, Desktop Second, Mobile Later.**

## 7.1 Primary Client — Browser Extension

Browser Extension 是 Kagishiro 的主要產品。

瀏覽器插件必須：

- 獨立運行。
- 直接連接用戶自己的 Infra。
- 具備獨立的 Device Identity。
- 具備獨立的 Authentication Session。
- 具備本地加密及解密能力。
- 支持完整的基礎密碼管理操作。

不得強制依賴：

- Kagishiro Desktop Application。
- Native Messaging Host。
- Kagishiro 本地常駐服務。
- Kaname 的中央服務。

對於用戶主動選擇的 Private Network Deployment，可以要求操作系統已經具備相應的私人網絡連接能力。

這與強制安裝 Kagishiro Desktop App 是不同的概念。

## 7.2 Browser Ecosystems

第一階段主要支持：

### Chromium

- Google Chrome：主要開發和測試環境。
- Microsoft Edge：第一階段兼容性測試。
- Brave：第一階段兼容性測試。
- Opera：後續兼容性測試。
- Vivaldi：後續兼容性測試。

### Gecko

- Mozilla Firefox：與 Chrome 同為主要支持目標。

應盡可能共享源代碼、UI、業務邏輯及 Cryptographic Core。

只在 Browser API、Manifest、Permission Model、Authentication Flow 或 Background Lifecycle 存在差異時使用 Browser-specific Adapter。

## 7.3 Desktop Application

Windows 和 macOS App 屬於 Secondary Client。

主要提供更完善的管理體驗：

- Advanced Vault Management。
- Credential Organization。
- Folder and Tag Management。
- Bulk Operations。
- Password Health Analysis。
- Import and Export。
- Device Management。
- Recovery Management。

Desktop App 不承擔 Browser AutoFill 的必要功能。

macOS 用戶在第一階段可以使用 Chrome 或 Firefox。

## 7.4 Mobile Application

未來支持：

- iOS。
- iPadOS。
- Android。

使用操作系統提供的：

- Native Credential Provider。
- Password AutoFill。
- Biometric Authentication。
- Keychain / Keystore。
- Passkey Integration。

## 7.5 Platform Priority

| Priority | Platform |
|---|---|
| P0 | Chrome |
| P0 | Firefox |
| P0 | Edge / Brave Compatibility |
| P1 | Opera / Vivaldi |
| P2 | Windows / macOS |
| P3 | iOS / iPadOS / Android |
| P4 | Safari |
| Future | Linux Desktop |

Safari 不應成為 MVP 的阻塞項目。

---

# 8. High-level System Architecture

Kagishiro 的整體架構分為以下 Layer。

| Layer | Responsibility |
|---|---|
| Presentation | Browser Extension、Desktop App、Mobile App |
| Client Application | Session、Authentication、Vault Operations |
| Platform Integration | Browser API、OS API、Secure Storage |
| Cryptographic | Encryption、Key Management、Device Trust |
| Protocol | API Contract、Vault Format、Trust Protocol |
| Network Security | Private Connectivity、Gateway、Traffic Protection |
| Identity | OIDC、MFA、User Authentication |
| Enrollment | Deployment Discovery、Device Registration |
| Backend | Authorization、Encrypted Vault CRUD |
| Storage | Encrypted Vault、Device Registry、Backup |
| Infrastructure | Cloud-native、Containers、Kubernetes |
| Deployment | One-click Deployment、IaC、Marketplace |
| Security Governance | Policy-as-Code、Security Validation |
| Release | Build、Signing、Artifact Distribution |
| Public Website | Documentation、Marketing、Advertising |

系統的主要通信路徑：

Authorized Client → Network Security Gateway → Identity and Device Authorization → Kagishiro Backend → Encrypted Vault Storage

Vault Encryption 和 Decryption 只允許在受信任客戶端執行。

服務端只允許持有：

- Encrypted Credential Data。
- Encrypted Key Material。
- Device Public Keys。
- Authorization Information。
- Necessary Operational Metadata。

服務端不得持有足以獨立解密 Vault 的完整秘密材料。

---

# 9. Core Security Architecture

Kagishiro 的安全體系包含十個主要 Security Domain。

| Domain | Responsibility |
|---|---|
| Supply Chain Security | Source Code、Dependency、Build、Release |
| Infrastructure Security | IAM、IaC、Container、Resource Isolation |
| Network Security | Exposure Minimization、Gateway、DDoS |
| Identity Security | OIDC、MFA、Session、Token Security |
| Device Trust | Device Enrollment、Proof of Possession、Revocation |
| Application Security | API Authorization、Validation、Error Handling |
| Cryptographic Security | Zero-Knowledge、E2EE、Key Lifecycle |
| Client Runtime Security | Browser Isolation、AutoFill、Sensitive Memory |
| Data Security | Encrypted Storage、Backup、Recovery、Integrity |
| Operational Security | Monitoring、Drift Detection、Incident Response |

以上全部屬於 Day 1 Architecture Requirements。

不是所有未來平台都需要在 MVP 實現，但任何已發布且投入實際使用的功能，必須具備相應的安全控制。

## 9.1 Independent Security Gates

正常 Vault Access 必須經過適用的安全關卡：

1. Network Access Control。
2. User Authentication。
3. Device Authentication and Authorization。
4. Local Vault Unlock。

通過其中一項，不代表自動通過其他項目。

例如：

- 擁有 AWS Administrator 權限，不代表可以解密 Vault。
- 登入 Cognito，不代表當前 Client 已經獲得設備授權。
- 擁有 Access Token，不代表持有對應 Device Private Key。
- 進入私人網絡，不代表可以取得 Vault Key。
- 知道 Master Password，也不應直接繞過設備及獨立高熵密鑰保護機制。

具體驗證次序可以按照部署環境及協議調整，但安全邊界不得被合併或取消。

---

# 10. Deployment Profiles

Kagishiro 計劃提供三類主要 Deployment Profile。

它們是不同部署方式，不是不同收費版本。

## 10.1 Cloud-native Deployment

利用公有雲服務商提供的 Managed Services。

特點：

- 無需長期維護 VPS。
- 無需維護操作系統。
- 利用 Cloud-native IAM。
- 使用雲端原生 Infrastructure Management。
- 利用 Managed Database 和 Identity Provider。
- 通過官方 Cloud Console 完成部署。

第一個 Cloud Provider 為 AWS。

## 10.2 Self-hosted Lite Deployment

使用 Docker Compose 或兼容的 Container Runtime。

適合：

- Individual VPS。
- NAS。
- Homelab。
- Windows PC。
- Mac mini。
- Linux Server。

特點：

- 不強制 Kubernetes。
- 不強制 Distributed Storage。
- 不要求自建完整 Private Cloud。
- 優先降低 Runtime Resource Consumption。
- 支持 AMD64 和 ARM64 作為主要目標。

## 10.3 Kubernetes Deployment

使用 Kubernetes / K3s 和 Helm。

適合：

- 已有 Kubernetes Cluster 的用戶。
- 技術能力較強的 Homelab 用戶。
- 希望使用多節點基礎設施的部署者。
- 未來企業客戶。

Kubernetes 不是普通個人用戶的必要依賴。

Single-node Kubernetes 不等於 High Availability。

## 10.4 Deployment Compatibility

所有 Deployment Profile 必須共享：

- Client Protocol。
- Cryptographic Specification。
- Vault Data Format。
- Device Authorization Protocol。
- Enrollment Workflow。
- Recovery Format。
- Security Constitution。

客戶端不應因為 Backend 部署方式不同而更換核心業務邏輯。

---

# 11. Cloud-native Infrastructure Architecture

## 11.1 AWS-first Strategy

AWS 是第一個正式支持的 Cloud-native Deployment。

以下為候選 AWS Infrastructure Components：

| AWS Service | Responsibility |
|---|---|
| Amazon Cognito | User Authentication |
| API Gateway | Public / Protected HTTPS Entry |
| AWS Lambda | Backend Execution |
| DynamoDB | Encrypted Vault and Device Registry |
| Amazon S3 | Encrypted Backup and Release Artifacts |
| AWS KMS | Additional Server-side Encryption |
| AWS IAM | Deployment and Runtime Permissions |
| AWS WAF | Optional or Required Traffic Protection, pending design |
| AWS Shield | Applicable DDoS Protection |
| Amazon SES | Email Verification and Notification |
| AWS End User Messaging SMS | Optional SMS Verification |
| CloudWatch | Operational and Security Monitoring |
| AWS Budgets | Cost Monitoring and Alerting |
| CloudFormation | Infrastructure Provisioning and Lifecycle |

具體服務及部署配置應依據實際安全需求、兼容性和成本確定。

不得為了架構完整而無條件部署所有 AWS 服務。

## 11.2 AWS API Gateway Security Decision

此前建議使用 API Gateway HTTP API。

考慮到新增的 Network Security Requirements，應重新評估：

- HTTP API。
- REST API。
- AWS WAF Integration。
- CloudFront or other applicable Edge Protection。
- Gateway Authentication。
- Device Proof Verification。
- Request Throttling。
- Gateway Error Sanitization。
- Origin Bypass Prevention。
- Cost Model。

REST API + WAF 屬於值得優先評估的候選方案。

最終方案必須同時滿足：

- Security Requirements。
- Browser Extension Compatibility。
- Low Operational Cost。
- Deployability。
- DDoS and Economic DoS Mitigation。

不能僅為降低成本而取消必要的安全控制。

## 11.3 Cloud-side Encryption

AWS KMS、DynamoDB Encryption 和 S3 Encryption 屬於額外的服務端安全保護。

它們不能取代 Application-level Client-side Encryption。

即使 Cloud Administrator 可以解密服務端靜態存儲加密層，也不應因此取得 Vault 明文。

---

# 12. Cloud-native One-click Deployment

## 12.1 Architecture Change from v0.1

v0.1 使用本地 Setup Installer：

Local Installer → Local Web Server → Cloud Authentication → OpenTofu → Infrastructure Deployment

v0.2 將 AWS 默認部署方式調整為：

Official Website / GitHub → AWS CloudFormation Launch Stack → AWS Authentication → Infrastructure Deployment

不再要求普通 AWS 用戶：

- 下載 Kagishiro Setup Installer。
- 在本機啟動臨時 Web Server。
- 安裝 AWS CLI。
- 安裝 OpenTofu。
- 手動輸入 AWS Access Key。
- 手動輸入 AWS Secret Access Key。
- 手動創建每一條 IAM Policy。
- 將 Cloud Credentials 交給 Kagishiro。

本地部署工具不再屬於 Cloud-native MVP 的必要組件。

## 12.2 AWS Deployment Workflow

1. 用戶訪問 Kagishiro 官方網站或可信 GitHub Release。
2. 選擇 Deploy to AWS。
3. 跳轉至 AWS 官方 CloudFormation Console。
4. 用戶在 AWS 完成身份驗證。
5. 選擇 Deployment Region。
6. 確認必要的 Owner Information 和部署參數。
7. 檢查部署所需的 IAM Capabilities。
8. 確認 CloudFormation Deployment。
9. AWS 創建 Kagishiro 所需資源。
10. 完成必要的安全配置驗證。
11. AWS 提供 Deployment Outputs。
12. 用戶打開自己的 Enrollment Portal。
13. 完成首次設備註冊及 Vault Initialization。

部署者仍然需要具備足夠的 Cloud Permissions。

One-click Deployment 不能繞過 Cloud Provider 的 IAM 控制。

## 12.3 Provider-native IaC

不要求所有 Cloud Provider 強制使用同一套 IaC Engine。

| Provider | Candidate Deployment Mechanism |
|---|---|
| AWS | CloudFormation |
| Azure | ARM / Bicep |
| GCP | OpenTofu 或其他適用部署方式 |
| VPS | Docker Compose / cloud-init / Packer |
| Kubernetes | Helm |
| Advanced Multi-cloud | OpenTofu |

OpenTofu 可以保留為進階部署方案或其他 Cloud Provider 的候選工具。

同一批 Infrastructure Resources 不應由多個 IaC Engine 同時管理。

## 12.4 Unified Deployment Contract

每種部署方式都必須提供一致的 Deployment Outputs。

包括：

- Deployment ID。
- Deployment Identity。
- Backend Endpoint。
- Enrollment Portal URL。
- Authentication Issuer。
- Supported Protocol Version。
- Applicable Network Connectivity Requirements。

這些 Outputs 不應包含：

- Master Password。
- Vault Encryption Key。
- 長期 Cloud Credentials。
- 長期有效的 Bootstrap Secret。
- Refresh Token。
- 可以直接授權新設備的永久憑證。

## 12.5 Infrastructure Artifact Distribution

Backend Artifact 和 IaC Template 可以通過可信的公開發布渠道分發。

要求：

- Immutable or Version-pinned Release。
- Artifact Integrity Verification。
- Release Signature。
- Build Provenance。
- SBOM。
- Dependency Version Locking。
- Regional Deployment Compatibility。
- Auditable Infrastructure Template。

發布資源不得被當作 Runtime Central Dependency。

部署完成後，用戶的 Backend 應使用自己的部署資源和運行副本。

Kaname 不得取得用戶 Cloud Account 的管理權限。

不得默認部署由 Kaname 遠程控制的管理 Agent。

不得默認允許未經用戶批准的 Backend 自動升級。

雲服務商是否能夠原生強制驗證制品完整性及簽名，需要在部署方案中具體驗證。

---

# 13. Self-hosted Infrastructure Architecture

Self-hosted Deployment 不應嘗試在個人 VPS 或 NAS 上重建整套 AWS、Azure 或 GCP。

只需要提供 Kagishiro 實際依賴的基礎設施功能。

## 13.1 Open-source Infrastructure Components

以下為候選組件：

| Managed Service Capability | Open-source Alternative |
|---|---|
| User Identity | Keycloak |
| Application Runtime | Java Container |
| API Gateway / Reverse Proxy | Traefik 或其他適用 Gateway |
| Database | PostgreSQL |
| Database Operator | CloudNativePG（Optional） |
| Object Storage | SeaweedFS（Optional） |
| Secrets Management | OpenBao（Optional） |
| Kubernetes | K3s / Kubernetes |
| Container Orchestration | Docker Compose |
| Application Packaging | Helm |
| TLS Certificate Management | cert-manager（Kubernetes） |
| Monitoring | Prometheus（Optional） |
| Email Notification | SMTP Integration |
| VM Image Build | Packer |
| First-boot Initialization | cloud-init |

所有候選組件仍需審查：

- Open-source License。
- Distribution Requirements。
- Commercial Use Rights。
- Security Maintenance Status。
- Dependency Security。
- Operational Complexity。
- Resource Consumption。

不應為個人部署引入不必要的基礎設施。

## 13.2 Self-hosted Lite Components

推薦基礎架構：

- Kagishiro Server。
- Enrollment Portal。
- Identity Provider。
- PostgreSQL。
- Internal Gateway。
- Network Connectivity Integration。
- Backup Mechanism。

其中 Enrollment Portal 可以與 Backend 共用部署制品，不一定需要獨立常駐 Container。

所有內部服務應在受限制的 Container Network 中運行。

Database、Identity Provider 原生端口和 Backend Internal Port 不得被默認發布到 Public Host Interface。

## 13.3 NAS and Personal Computer Requirements

支持 NAS、Windows、macOS 和 Linux 部署時，需要考慮：

- AMD64 / ARM64 Architecture。
- Linux Container Compatibility。
- Container Runtime Licensing。
- Host Firewall。
- IPv4 and IPv6。
- Sleep and Hibernation。
- Host Restart。
- Automatic Service Recovery。
- Persistent Storage。
- Disk Encryption。
- Independent Backup。
- Operating System Security Updates。

普通 PC 或 Mac 在關機、休眠或斷網時，Backend 可能不可用。

Kagishiro 不應將個人設備部署描述為天然具備 High Availability。

## 13.4 Marketplace Distribution

未來可以發布適用於 VPS Marketplace 的安裝包。

候選渠道包括 DigitalOcean 和其他支持 One-click Application 的供應商。

需要提供：

- Versioned VM Image。
- Packer Build Definition。
- First-boot Initialization。
- Default Firewall Configuration。
- TLS Configuration。
- Secure Owner Initialization。
- Update and Recovery Documentation。
- Security Support Information。

Marketplace Image 不得預置：

- 共享管理員密碼。
- 共享 Device Private Key。
- 共享 Vault Encryption Key。
- 共享 Deployment Secret。
- 可跨不同用戶實例使用的初始化憑證。

所有部署實例的秘密材料必須獨立生成。

Marketplace 上架屬於未來分發能力，不是 MVP 的必要條件。

---

# 14. Network Security Architecture

Network Security 是 Kagishiro 的獨立 Security Domain。

其目標不僅是防止密碼被竊取，還包括：

- 降低部署實例被批量發現的概率。
- 防止內部服務直接暴露。
- 防止未授權客戶端進入 Backend。
- 最小化 Service Fingerprinting。
- 減少 DDoS Attack Surface。
- 限制 Economic Denial of Service。
- 防止 Internal Error Information Leakage。
- 支持安全的遠程訪問。

## 14.1 Internet-wide Scanning Threat

必須假設攻擊者可以：

- 掃描大量 Public IP。
- 掃描常見及非標準端口。
- 觀察 HTTP Response。
- 觀察 TLS Behaviour。
- 識別 Service Fingerprint。
- 分析公開 Source Code。
- 分析已發布的 IaC Template。
- 獲得全部 API Path。
- 針對已知版本及依賴發起攻擊。
- 對已發現的部署入口產生大量請求。

如果 Kagishiro 所有部署使用相同的專屬 Public Port 或具有高度辨識度的未授權響應，可能形成大規模共同攻擊面。

因此不得依賴固定 Public Port、隨機 Port 或秘密 API Path 作為主要安全機制。

## 14.2 Public Exposure Policy

以下服務默認禁止直接暴露於 Internet：

- PostgreSQL。
- Internal Vault Backend。
- Keycloak Management Interface。
- Kubernetes API Server。
- Docker Management API。
- Container Management Interface。
- Prometheus Metrics。
- Debug Interface。
- Actuator。
- Internal Health Check。
- Infrastructure Management Interface。
- NAS Management Interface。

必要的 Public Gateway、身份驗證入口及受保護的 Enrollment Entry 屬於明確管理的外部訪問邊界。

它們不應被誤認為完全不可探測。

不得存在可以繞過 Security Gateway 直接訪問 Backend 的備用入口。

## 14.3 Standard Public HTTPS Entry

如果部署方案需要 Public Gateway，應優先使用標準 HTTPS Entry，而不是具有 Kagishiro 專屬辨識度的固定端口。

Public Gateway 應負責適用的：

- Traffic Filtering。
- Request Size Limiting。
- Authentication。
- Rate Limiting。
- Request Validation。
- Device Proof Validation。
- Error Sanitization。
- Backend Isolation。

未經授權的流量應盡可能在進入高成本業務服務之前被拒絕。

標準 HTTPS 不能保證 Gateway 不會被發現。

## 14.4 Network Connectivity Modes

Kagishiro 應設計統一的 Network Connectivity Abstraction。

### Mode A — Managed HTTPS Gateway

適用於 Cloud-native Deployment。

使用雲服務商提供的 HTTPS Gateway 和適用安全服務。

優點：

- 瀏覽器插件可以直接連接。
- 不需要額外 VPN Client。
- 使用雲服務商的基礎設施防護。

限制：

- Public Gateway 仍然可能被發現。
- 未授權客戶端仍可能向 Public Gateway 發出請求。
- Gateway 可能產生流量及請求費用。

### Mode B — Private Overlay Network

適用於高安全需求的 Self-hosted Deployment。

候選技術：

- WireGuard。
- Headscale。
- Tailscale-compatible Connectivity。
- 其他經過審查的 Private Overlay Network。

Vault Service 只能由已加入受信任私人網絡的設備訪問。

普通 Public Internet Scanner 不應能直接訪問 Private Vault Service。

需要考慮：

- NAT Traversal。
- CGNAT。
- Dynamic Public IP。
- Control Plane Availability。
- Relay Availability。
- Network Device Revocation。
- Access Control Policy。

普通桌面 Chrome 和 Firefox 插件不應被假定可以自行建立完整的系統級 WireGuard VPN。

Private Overlay Mode 可能要求用戶預先配置額外的 Network Client。

### Mode C — Outbound-only Reverse Tunnel

適合希望從 Internet 訪問家庭 NAS、PC、Mac 或 VPS，同時不安裝額外 VPN Client 的用戶。

Origin Server 主動建立 Outbound Tunnel 至受保護的 Public Gateway。

要求：

- Origin 不開放 Kagishiro Public Inbound Port。
- Origin 不需要 Public Port Forwarding。
- Origin Authentication。
- Tunnel Authentication。
- Gateway Access Control。
- Gateway Rate Limiting。
- Prevent Direct Origin Bypass。
- Protect Origin Network Information。

候選實現：

- Cloudflare Tunnel Integration。
- User-owned Reverse Tunnel Gateway。
- 其他成熟、經過安全審查的隧道服務。

Cloudflare 屬於可選的第三方服務，不得成為所有 Kagishiro 部署的強制依賴。

Reverse Tunnel Gateway 本身仍可能暴露於 Internet。

其作用是保護 Origin，而不是保證整個系統完全不可探測。

### Mode D — LAN-only

Vault 僅允許在用戶的私人局域網中使用。

不提供 Public Internet Remote Access。

仍然需要：

- TLS。
- User Authentication。
- Device Authorization。
- Vault Unlock。

不得將 LAN 視為天然可信環境。

### Mode E — Direct Public HTTPS

用戶自行配置的進階部署選項。

默認關閉。

只有滿足明確的安全基準及部署驗證要求時，才可以成為正式支持的模式。

不得因為用戶選擇 Self-hosted Deployment 就默認開放 Public Backend Port。

## 14.5 Network Privacy Limitations

Kagishiro 不應承諾：

- 完全不可被掃描。
- 完全不可被網絡觀測。
- 完全隱藏所有 Public Gateway。
- 完全阻止攻擊者發出網絡數據包。
- 完全防止流量分析。
- 完全阻止 ISP 或 Relay Provider 獲得必要 Metadata。

正確的安全目標是：

1. 盡可能降低 Deployment Discoverability。
2. 隔離及保護 Origin Infrastructure。
3. 阻止未授權 Vault Access。
4. 限制 Resource Consumption。
5. 保持 Vault Cryptographic Confidentiality。

即使攻擊者知道 Backend Address，安全模型也必須繼續成立。

---

# 15. Service Fingerprinting & Error Handling

## 15.1 External Information Disclosure Policy

未經授權的客戶端不得從 Kagishiro 業務響應取得：

- Kagishiro Version。
- Java Stack Trace。
- Rust Panic Details。
- SQL Exception。
- Database Driver Information。
- Internal IP Address。
- Cloud Account ID。
- Internal Resource Identifier。
- Kubernetes Namespace。
- Container Name。
- Internal File Path。
- Device Registry Information。
- Vault Record Count。
- Existing User Account Information。

所有對外錯誤應遵循最小必要信息原則。

## 15.2 Error Response Requirements

需要統一管理：

- Invalid Authentication。
- Invalid Device Proof。
- Invalid Request。
- Unknown Resource。
- Rate Limit Exceeded。
- Backend Failure。
- Dependency Failure。
- Unexpected Exception。

未授權響應不應包含不必要的產品專屬 Banner 或技術特徵。

Gateway、Identity Provider、Reverse Proxy 和 Backend 各層都需要納入 Error Handling Review。

不得只處理 Java Application Exception，而忽略上游服務自動生成的 Error Response。

協議要求公開的 Metadata、標準身份驗證響應及必要的狀態碼可以保留，但不得包含私人資源信息。

## 15.3 Internal Diagnostics

詳細異常可以進入受保護的服務端日誌，但必須：

- Redact Sensitive Data。
- Restrict Log Access。
- Limit Log Retention。
- Avoid Logging Secrets。
- Avoid Unbounded Error Log Generation。
- Protect Diagnostic Exports。

匿名用戶不得訪問 Debug、Metrics、Management 或 Internal Diagnostic Endpoint。

## 15.4 Fingerprinting Limitations

TLS Certificate、DNS Record、Cloud Provider Header、OIDC Endpoint 和其他必要通信信息仍可能暴露部分技術平台特徵。

Service Fingerprint Minimization 屬於 Defense-in-depth，而不是主要 Cryptographic Security Boundary。

---

# 16. DDoS & Economic Denial of Service

Kagishiro 必須考慮兩種不同威脅：

### Availability Attack

攻擊者消耗 Bandwidth、CPU、Memory、Connection Pool 或 Database Capacity，使正常用戶無法訪問密碼。

### Economic Denial of Service

攻擊者觸發大量付費 Cloud Resource Consumption，使受害者產生額外雲服務費用。

Serverless Architecture 不代表天然免疫 Economic DoS。

## 16.1 Required Protection Areas

- Gateway-level Rate Limiting。
- Request Size Limits。
- Early Authentication。
- Per-device Request Limits。
- Global Resource Limits。
- Backend Concurrency Limits。
- Database Resource Limits。
- Connection Limits。
- Timeout Configuration。
- Log Rate Control。
- Email and SMS Sending Quotas。
- Enrollment Request Rate Limits。
- Replay Protection。
- Retry and Backoff Policy。
- Circuit Breaker。
- Emergency Lockdown。
- Cost Monitoring。
- Anomaly Notification。

具體控制機制必須按 Deployment Profile 設計。

## 16.2 Cloud-native Deployment

應評估 Cloud Provider 提供的：

- DDoS Protection。
- WAF。
- Edge Traffic Filtering。
- API Gateway Throttling。
- Lambda Concurrency Control。
- Database Capacity Control。
- Budget Notification。

不得將 Budget Alert 或 Best-effort Throttling 宣稱為絕對費用上限。

## 16.3 Self-hosted Deployment

應優先保護：

- Origin Server。
- Home Internet Bandwidth。
- VPS Public Interface。
- Reverse Tunnel Gateway。
- Container Resource Limits。
- Database Connections。
- Host Resource Consumption。

應避免大量未授權請求觸發昂貴的 Cryptographic Operation、Database Query、Email Sending 或 Backend Processing。

## 16.4 Emergency Lockdown

用戶應有辦法在遭遇異常流量時，通過獨立、可信的管理渠道：

- Suspend Public Access。
- Disable Enrollment。
- Disable Notification Sending。
- Revoke Suspicious Sessions。
- Restrict Network Access。
- Restore Normal Operation。

Emergency Lockdown 不得刪除 Vault Data 或使正常 Recovery Material 失效。

---

# 17. Identity & Permission Model

Kagishiro 必須區分不同層級的 Identity。

## 17.1 Infrastructure Owner

擁有 Cloud Account、VPS、NAS 或物理主機的管理權限。

可以：

- 建立及刪除 Infra。
- 修改 Cloud Policy。
- 修改 Firewall。
- 管理 Container。
- 修改 Backend Runtime。
- 恢復 Infrastructure。

Infrastructure Owner 的管理權限不等同於 Vault 解密權限。

## 17.2 Deployment Identity

用於首次部署、升級及維護。

應優先使用：

- Provider-supported Authentication。
- Temporary Credentials。
- Least-privilege Deployment Permissions。

不得將 Deployment Credentials 保存於普通 Vault Client。

## 17.3 Runtime Identity

Backend 和 Infrastructure Component 的運行身份。

只允許訪問完成其職責所必需的資源。

## 17.4 Vault Owner

可以：

- 管理 Credentials。
- 管理 Authorized Devices。
- 批准新設備。
- 撤銷設備。
- 修改 Master Password。
- 執行 Backup and Recovery。

Vault Owner 不需要具備 Cloud Administrator 權限。

## 17.5 Authorized Device

每個獨立 Client Instance 應擁有獨立 Device Identity。

例如：

- Chrome Extension on Windows。
- Firefox Extension on Windows。
- Chrome Extension on macOS。
- Windows Desktop App。
- Future iOS App。

同一臺電腦上的 Chrome 和 Firefox 仍應被視為不同 Client Instance。

## 17.6 Unauthorized Device

即使擁有以下信息，也不應直接取得 Vault 解密能力：

- Backend URL。
- Deployment ID。
- Connection Configuration。
- User Login Credentials。
- Copied Bearer Token。
- Enrollment URL。

---

# 18. Infrastructure Discovery & Enrollment Portal

## 18.1 Problem Definition

Kagishiro 不存在統一的中央 Backend Endpoint。

每套部署都擁有自己的：

- Backend Address。
- Identity Provider。
- Deployment Identity。
- Device Registry。
- Vault Storage。

通用客戶端需要安全地發現並連接用戶自己的部署。

不得建立由 Kaname 維護的中央映射服務。

## 18.2 Tenant-hosted Enrollment Portal

每套 Infra 應提供自己的 Enrollment Portal。

該 Portal 部署於用戶自己的 Infrastructure。

其職責：

- Deployment Discovery。
- Owner Authentication。
- Step-up Authentication。
- Enrollment Confirmation。
- Pairing Invitation。
- QR Code Generation。
- First Device Initialization。
- Additional Device Registration。
- Enrollment Status。
- Security Notification。

Portal 不提供 Web Vault。

Portal 不應持有 Vault Key。

Portal 不應要求用戶輸入 Kagishiro Master Password。

Portal 應與普通 Vault Operations 使用不同的安全策略，並具備獨立的 Enrollment Rate Limit。

## 18.3 No Persistent Configuration File Workflow

普通用戶不需要下載或手動保管長期 Connection Config File。

客戶端通過受驗證的 Enrollment Workflow 獲取必要連接信息。

Connection Configuration 可以包含：

- Deployment Identity。
- Backend Endpoint。
- OIDC Issuer。
- Public OAuth Client ID。
- Protocol Version。
- Trust Anchor Information。

Configuration 本身不應具有設備授權能力。

即使 Configuration 被複製，也不能直接造成 Vault 明文洩露。

Recovery Kit 和獨立加密備份屬於不同安全用途，不受普通 Config File Workflow 限制。

## 18.4 Deployment Trust

HTTPS 只能證明客戶端正在與指定域名或服務地址建立經過驗證的連接，不能單獨證明該部署屬於真正的 Vault Owner。

因此需要：

- Initial Trust Bootstrap。
- Deployment Identity。
- Trusted Enrollment Context。
- Deployment Identity Verification。
- Subsequent Device Trust Transfer。

首次信任不能依賴由未經驗證的網頁自行提供的公鑰和自我聲明。

具體 Trust Anchor、簽名及密鑰傳遞協議必須在正式安全規範中確定。

---

# 19. Business Workflow — First Device Enrollment

第一臺設備的註冊是特殊流程，因為此時尚未存在 Trusted Device。

必須防止第一個訪問 Enrollment Portal 的陌生人取得 Vault Owner 身份。

## 19.1 Cloud-native Bootstrap

初始信任應建立於：

- 已經完成驗證的 Cloud Deployment Identity。
- 明確指定的 Vault Owner。
- 部署者對首次設備的明確授權。
- Short-lived Bootstrap Authorization。
- Single-use Initialization。

具體機制需要獨立安全設計。

不能僅依靠公開 CloudFormation Output 或普通 Email Login 建立完整的 Cryptographic Trust。

## 19.2 Self-hosted Bootstrap

初始信任應建立於：

- Host Administrator。
- Local Trusted Management Context。
- Protected First-boot Initialization。
- Short-lived Bootstrap Authorization。
- 明確指定的 Owner Identity。

不得默認允許從任意 Public Network 完成首次管理員初始化。

## 19.3 Initialization Workflow

1. Infrastructure 完成部署。
2. Infrastructure Security Validation 通過。
3. Deployment 處於等待首次初始化狀態。
4. 部署者建立或確認 Vault Owner Identity。
5. 生成一次性首次設備授權。
6. Owner 訪問自己的 Enrollment Portal。
7. Owner 完成 Authentication and Step-up Authentication。
8. Owner 安裝並打開 Browser Extension。
9. Client 驗證 Deployment Trust。
10. Client 在本地生成 Device Key Pair。
11. Client 提交首次設備註冊請求。
12. 系統驗證 Bootstrap Authorization。
13. Owner 在可信 Client Interface 設定 Master Password。
14. Client 在本地生成必要的 Vault Key Material。
15. Client 上傳加密後的初始化數據。
16. Backend 原子性完成首次初始化。
17. Bootstrap Authorization 被消耗。
18. 首次初始化入口失效。
19. 系統進入正常運行狀態。

初始化必須考慮：

- Concurrent Initialization。
- Replay。
- Interrupted Initialization。
- Partial Failure。
- Bootstrap Expiration。
- Unauthorized Reset。

不得因首次初始化失敗而自動進入無安全保護的管理模式。

---

# 20. Business Workflow — Additional Device Enrollment

用戶新增設備時不需要重新部署 Infrastructure，也不需要重新登入 Cloud Console。

## 20.1 Owner Verification

用戶訪問自己 Deployment 的 Enrollment Portal。

完成：

- User Authentication。
- MFA 或其他適用 Step-up Authentication。
- 本次設備註冊確認。

可以通過預留 Email 或手機渠道發送一次性確認連結。

Email / SMS Confirmation 不得單獨授予 Vault Key。

## 20.2 Invitation Generation

Portal 生成短時有效的 Enrollment Invitation。

Invitation 應：

- Single-use。
- Short-lived。
- Deployment-bound。
- Enrollment-request-bound。
- Replay-resistant。
- Revocable。

不得包含長期有效的 Vault Access Credential。

不得包含明文 Vault Key。

## 20.3 Browser Extension Enrollment

推薦採用 User-initiated Enrollment。

用戶在自己的 Enrollment Portal 頁面：

1. 主動打開 Kagishiro Extension。
2. Extension 識別當前頁面的 Enrollment Context。
3. Extension 獲得必要連接參數。
4. Extension 自行驗證 Backend Identity。
5. Extension 在本地生成 Device Key Pair。
6. Extension 發起 Device Enrollment Request。

不得允許任意網頁直接修改 Extension Configuration。

不得建立對任意網站無限制開放的 External Messaging Interface。

## 20.4 Desktop Enrollment

未來 Desktop App 可以通過受控的 Deep Link 啟動註冊流程。

Deep Link 可以攜帶非秘密連接信息或短時 Pairing Request Identifier。

不得通過 Deep Link 無條件授權新設備、覆蓋現有配置或傳遞長期秘密。

## 20.5 Mobile Enrollment

未來 Mobile App 可以通過掃描 QR Code 取得 Enrollment Invitation。

QR Code 即使被複製，也不應直接導致 Vault Key 洩露。

## 20.6 Trusted Device Approval

至少一臺已有的 Authorized Device 應確認新增設備，除非使用經過安全設計的獨立 Recovery Procedure。

批准流程需要考慮：

- 新設備公鑰驗證。
- Pairing Context Binding。
- User Confirmation。
- Man-in-the-middle Protection。
- Replay Protection。
- Key Substitution Protection。

Backend 單方面將某個設備標記為 Authorized，不應自動賦予其解密能力。

## 20.7 Secure Key Provisioning

受信任設備使用經過安全審查的 Cryptographic Protocol，向新設備提供必要的受保護密鑰材料。

Backend 不得獲得明文 Vault Key。

## 20.8 Security Notification

完成新設備註冊後：

- 記錄 Device Enrollment Event。
- 失效 Pairing Invitation。
- 通知 Vault Owner。
- 更新 Device Registry。

通知失效不能導致安全授權流程被跳過。

---

# 21. Business Workflow — Daily Authentication & Unlock

Kagishiro 必須區分：

| Security Context | Purpose |
|---|---|
| Network Authorization | 允許連接私人服務或受保護 Gateway |
| User Authentication | 驗證 Vault Owner 身份 |
| Device Authentication | 證明 Client 持有已授權的設備身份 |
| Vault Unlock | 在本地取得解密能力 |

## 21.1 Client Startup

Client 讀取已保存的 Deployment Connection Information。

## 21.2 Secure Connection

Client 驗證：

- Network Availability。
- TLS。
- Deployment Identity。
- Backend Compatibility。

## 21.3 User Authentication

通過 OIDC 和適用的 Authentication Flow 建立 Session。

Master Password 與 Identity Provider Login Password 應屬於不同的安全用途。

## 21.4 Device Authentication

Client 必須證明自己持有對應的 Device Private Key。

候選機制包括：

- Standards-based Proof of Possession。
- Sender-constrained Token。
- DPoP。
- 適用的 Certificate-based Authentication。

具體方案需要驗證 Browser、Identity Provider 和 Gateway 的兼容性。

不得將單純持有可複製的 Bearer Token 視為完整 Device Authentication。

## 21.5 Local Vault Unlock

用戶在 Kagishiro Client 自身可信界面輸入 Master Password。

Client 在本地完成 Key Derivation 及 Vault Key Unlock。

Master Password 不得發送至：

- Backend。
- Enrollment Portal。
- Identity Provider。
- Kagishiro Website。
- Third-party Service。

## 21.6 Session and Lock

需要明確區分：

- Authentication Session。
- Device Authorization。
- Vault Unlock Session。

Vault Lock 應清除當前會話中不再需要的解密能力。

Logout 還需要處理相應的 Authentication Material。

應支持：

- Idle Timeout。
- Manual Lock。
- Browser Restart。
- Session Expiration。
- Operating System Lock（平台支持時）。
- Device Revocation。

---

# 22. Business Workflow — Credential Lifecycle

## 22.1 Password Save

Browser Extension 識別 Login、Registration 或其他 Credential Submission Form。

在取得必要信號後提示用戶保存。

用戶確認後：

1. 確認 Website Origin。
2. 確認 Username。
3. 建立 Credential Record。
4. 在本地執行加密。
5. 上傳 Encrypted Record。
6. Backend 驗證授權及數據格式。
7. 保存密文。
8. Client 清理不再需要的敏感明文。

不得聲稱可以百分之百準確識別所有網站登入或註冊成功狀態。

## 22.2 AutoFill

默認使用 User-triggered AutoFill。

流程：

1. 用戶訪問網站。
2. Extension 識別登入表單。
3. 驗證 Website Origin。
4. 查找匹配的 Credential。
5. 用戶選擇或確認填寫。
6. 驗證 Session 和 Device Authorization。
7. 獲得必要的 Encrypted Record。
8. 在本地按需解密單條 Credential。
9. 再次確認目標 Tab、Frame 和 Origin。
10. 將必要的 Username 和 Password 填寫至目標頁面。
11. 清理不再需要的敏感數據。

不得向 Content Script 傳遞完整 Vault 或 Vault Key。

默認禁止：

- 不安全的 HTTP AutoFill。
- 未經授權的跨域 iframe AutoFill。
- 未經用戶觸發的密碼填寫。
- 任意網頁調用解密功能。
- Origin 不匹配時自動填寫。
- 使用模糊域名匹配繞過安全策略。

密碼填入目標網頁後，目標網頁可能讀取該密碼。

這屬於 AutoFill 無法消除的信任邊界。

## 22.3 AutoUpdate

Extension 識別可能的 Password Change。

確認：

- Website Origin。
- Username。
- Existing Credential。
- User Authorization。

用戶確認後執行 Client-side Encryption，並提交 Encrypted Record Update。

Backend 應使用適當的 Version Control 防止並發覆蓋。

不得僅因網頁出現新的 Password Field 就靜默覆蓋原密碼。

## 22.4 Copy Password

用戶主動觸發 Copy Password 時：

- 驗證 Vault Unlock State。
- 僅解密當前 Credential。
- 將必要明文寫入 Clipboard。
- 不將密碼放入不必要的 UI State。
- 在平台支持時限制 Clipboard History 和 Cloud Clipboard。
- 在合理時間內盡可能清除仍由 Kagishiro 控制的 Clipboard Content。

不得聲稱可以阻止具有足夠系統權限的程序監控 Clipboard。

## 22.5 Password Generation

Password Generator 必須在本地執行。

使用 Cryptographically Secure Random Number Generator。

生成的密碼不得上傳至 Kagishiro 官方服務或第三方 Password Generation Service。

## 22.6 Credential Management

所有主要 Client 應提供：

- Create。
- Read Metadata。
- Update。
- Delete。
- Search。
- Copy。
- Generate。
- Save。
- Device Management。

是否允許直接 Reveal Password 屬於需要明確決定的產品策略。

敏感操作必須經過明確授權。

---

# 23. Cryptographic Architecture

## 23.1 Zero-Knowledge Requirements

- Credential Data 必須在 Client-side Encryption 後才允許持久化至 Backend。
- Backend 不得接收 Vault 密碼明文。
- Backend 不得持有完整解密密鑰。
- Master Password 不得上傳。
- Cloud-side Encryption 不得取代 Client-side Encryption。
- 所有 Client-to-Backend Communication 必須使用可信 TLS。
- Vault Payload 在應用層仍應保持密文狀態。

Authentication Metadata 和必要 Protocol Metadata 並不一定全部屬於應用層 Vault 密文，應明確定義可見範圍。

## 23.2 Candidate Cryptographic Baseline

| Technology | Purpose |
|---|---|
| RustCrypto | Cryptographic Library Ecosystem |
| Argon2id | Password-based Key Derivation |
| AES-256-GCM | Authenticated Encryption |
| HKDF | Key Derivation and Key Separation |
| CSPRNG | Cryptographic Randomness |
| zeroize | Best-effort Memory Clearing |
| Public-key Cryptography | Device Identity and Key Provisioning |

以上是候選技術基線，不是完整 Cryptographic Protocol。

不得自行發明加密算法。

## 23.3 Key Management

需要正式定義：

- Master Password。
- Secret Key or Independent High-entropy Secret。
- Device Authentication Key。
- Device Encryption Key。
- Key Encryption Key。
- Vault Encryption Key。
- Record Encryption Key（如需要）。
- Recovery Key。
- Key Version。
- Key Rotation。

應考慮 Master Password 配合獨立高熵秘密材料的 Two-secret Design，以減少服務端數據外洩後的 Offline Password Guessing Risk。

所有密鑰之間的關係、生成方式、使用範圍及生命周期必須由正式 Cryptographic Specification 定義。

## 23.4 Data Integrity

除了 Confidentiality，還需要考慮：

- Authenticated Encryption。
- Nonce Management。
- Record Substitution。
- Cross-deployment Data Substitution。
- Replay。
- Rollback。
- Record Version Integrity。
- Key Version Integrity。
- Device Key Substitution。
- Malicious Backend Behaviour。

不能假設 AES-GCM 單獨解決所有 Replay 或 Rollback 問題。

## 23.5 Metadata Encryption

以下業務信息應當加密：

- Password。
- Username。
- Website URL。
- Credential Title。
- Notes。
- Custom Fields。
- 未來 TOTP Secret。

服務端僅保存必要的技術 Metadata。

例如：

- Random Record ID。
- Record Version。
- Encryption Format Version。
- Nonce。
- Necessary Operational Metadata。

Backend 仍然可能觀測記錄數量、密文大小及訪問時間。

不得宣稱完全不存在 Metadata Leakage。

---

# 24. Client Runtime Security

## 24.1 Just-in-Time Decryption

密碼應在必要的用戶授權操作期間按需解密。

不得預先解密整個 Vault，並將所有密碼明文長期保存在內存中。

必要的明文操作包括：

- Password Input。
- AutoSave。
- AutoUpdate。
- AutoFill。
- Copy。
- Explicit Reveal（如支持）。
- Import。
- Recovery。

## 24.2 Sensitive Data Persistence

不得將密碼明文、Master Password 或未受保護的 Vault Key 持久化於：

- LocalStorage。
- Browser Sync Storage。
- 普通本地文件。
- Application Logs。
- Diagnostic Report。
- Crash Report。
- Telemetry。
- Global UI State。
- Unprotected Clipboard History。

## 24.3 Sensitive Memory Management

應使用 Rust 等適當技術，盡可能控制：

- Secret Buffer。
- Sensitive Memory Lifetime。
- Memory Copy。
- Key Zeroization。
- Cryptographic Session Cleanup。

必須承認 JavaScript、WASM、Dart、FFI、Garbage Collection 及 Operating System 可能產生額外內存副本。

Memory Zeroization 屬於 Best-effort Security Control。

不得承諾完全消除 CPU Register、Memory Dump、Swap 或 OS-level Memory Remanence。

## 24.4 Browser Trust Boundary

Browser Extension 應明確分離：

- Untrusted Website。
- Content Script。
- Privileged Extension Context。
- Cryptographic Core。

Content Script 不得持有 Vault Key。

不得提供任意 Credential Decryption Message Interface。

Privileged Context 必須驗證：

- Message Sender。
- Request Schema。
- Tab。
- Frame。
- Origin。
- User Intent。
- Session State。

## 24.5 Browser Lifecycle

需要處理：

- Chromium Manifest V3 Background Lifecycle。
- Firefox Background Lifecycle。
- Service Worker Termination。
- Browser Restart。
- Extension Reload。
- Extension Update。
- Multiple Browser Profiles。
- Multiple Tabs。
- Session Expiration。

不得為了避免重新 Unlock 而持久化未受保護的 Vault Key。

## 24.6 Device Key Protection

Browser Extension 的 Key Protection Capability 與 TPM、Secure Enclave 或 Native Keychain 不完全相同。

必須通過 POC 和安全評估確定：

- Device Private Key Storage。
- Non-exportable Key Capability。
- Protection against File Copy。
- Profile Migration Behaviour。
- Browser Sync Behaviour。
- Key Recovery。
- Session Binding。

Non-exportable Key 不能被直接視為可以抵禦已控制 Extension Runtime 的攻擊者。

---

# 25. Local Data & Availability Strategy

MVP 採用 Online-first、No Persistent Vault Cache 策略。

默認不持久化完整 Vault Cache。

允許保存必要且適當受保護的：

- Connection Configuration。
- Deployment Identity。
- Device Identifier。
- Device Private Key。
- Authentication Material。
- Application Settings。

不得持久化：

- Master Password。
- Plaintext Vault Key。
- Plaintext Credential Database。
- Plaintext Password History。

用戶可能在以下情況無法取得正常在線 Vault Access：

- Cloud Provider Outage。
- Home Internet Outage。
- VPS Failure。
- NAS Shutdown。
- PC Sleep。
- Private Network Failure。
- Reverse Tunnel Failure。
- Identity Provider Failure。

這是當前產品接受的 Availability Trade-off。

不是降低 Cryptographic Security 的理由。

未來可以評估 Optional Encrypted Offline Cache。

Offline Cache 不屬於當前 MVP。

---

# 26. Device Revocation, Key Rotation & Recovery

## 26.1 Device Management

用戶必須可以查看：

- Device Name。
- Device Type。
- Registration Time。
- Last Access Time。
- Authorization Status。
- Current Device。
- Pending Enrollment Request。

必須支持：

- Approve。
- Reject。
- Revoke。
- Rename。
- Review Security Events。

## 26.2 Device Revocation

設備撤銷後，應阻止其後續正常 Backend Access。

撤銷不能使已被複製的 Password 或 Key Material 自動失效。

如果懷疑 Device Key、Vault Key 或 Password 已洩露，需要具備適當的：

- Session Revocation。
- Device Key Rotation。
- Vault Rekey。
- Credential Rotation。

應明確區分 Master Password Change 和 Vault Encryption Key Rotation。

## 26.3 Backup Requirements

必須支持：

- Encrypted Vault Backup。
- Independent Backup Location。
- Backup Integrity Validation。
- Recovery Material。
- Backup Version Management。
- Restoration Test。
- Migration to Another Deployment。

用戶不應只有一份與現有 Infra 共存亡的 Backup。

## 26.4 Disaster Recovery

需要處理：

- All Devices Lost。
- Cloud Account Lost。
- NAS Failure。
- VPS Failure。
- Identity Provider Failure。
- Infrastructure Deletion。
- Database Corruption。
- Deployment Migration。
- Compromised Key Material。

Identity Provider Password Reset 不得繞過 Vault Encryption。

Cloud Administrator Privilege 不得自動授予 Vault Key。

Email / SMS Account Control 不得單獨成為解密能力的來源。

## 26.5 Circular Dependency

必須考慮用戶可能將 Cloud Provider Login Credential 本身保存於 Kagishiro。

應提供獨立 Recovery Kit 和安全的 Cloud Account Recovery Information 保管建議。

不得要求用戶只能通過現有 Kagishiro Vault 才能恢復 Kagishiro Infrastructure。

## 26.6 No Vendor Recovery Backdoor

Kaname 不持有：

- Universal Recovery Key。
- Master Decryption Key。
- Centralized Recovery Secret。

如果用戶遺失所有必要解密及恢復材料，Vault Data 可能永久無法恢復。

---

# 27. Infrastructure Security Admission Control

Kagishiro 不應只依賴 Documentation 指導用戶配置安全措施。

應建立自動化的 Security Configuration Validation。

## 27.1 Pre-deployment Validation

部署前應檢查：

- Infrastructure Template Integrity。
- IAM Permission Scope。
- Public Resource Exposure。
- Network Configuration。
- Default Credentials。
- Required TLS Configuration。
- Authentication Configuration。
- Backup Protection。
- Runtime Security Policy。

## 27.2 Post-deployment Validation

部署完成後應驗證：

- Backend Health。
- Required Authentication。
- Device Authorization Enforcement。
- Public Network Exposure。
- Gateway Bypass。
- Database Isolation。
- Container Port Publishing。
- IPv4 / IPv6 Configuration。
- Debug Interface Exposure。
- Certificate Validity。
- Deployment Identity。

## 27.3 Security Baseline Enforcement

| Unsafe Condition | Expected Behaviour |
|---|---|
| Public Database | Reject deployment |
| Missing Authentication | Reject activation |
| Missing Device Authorization | Reject Vault Access |
| Untrusted TLS | Reject connection |
| Unprotected First Device Setup | Reject initialization |
| Default Shared Admin Password | Reject initialization |
| Direct Backend Gateway Bypass | Reject deployment or activation |
| Public Debug Interface | Reject production activation |
| Invalid Release Integrity | Reject installation |
| Unsafe Cryptographic Configuration | Reject affected operation |
| Security Gateway Unavailable | Do not bypass gateway |

對安全基準違規應採取適當的 Fail Closed。

不能可靠驗證的安全屬性不得被標記為已通過。

## 27.4 Infrastructure Drift Detection

部署完成後，用戶可能自行修改：

- IAM Policy。
- Firewall。
- API Gateway Configuration。
- Container Configuration。
- Kubernetes Network Policy。
- TLS Configuration。
- Database Access Policy。

應提供適當的 Drift Detection、告警及關鍵違規處理。

Infrastructure Owner 或 Host Root Administrator 最終可以修改甚至停用這些控制。

Kagishiro 不能保證完全抵禦掌握整個 Infrastructure 的管理員對服務可用性及運行環境的控制。

即使 Infrastructure 被修改，仍應盡可能保持 Client-side Cryptographic Security。

## 27.5 Candidate Security Validation Tools

- Open Policy Agent。
- Conftest。
- Checkov。
- Kyverno。
- Trivy。
- kube-bench。

這些是候選工具。

不要求將所有工具都引入 Runtime Infrastructure。

---

# 28. Infrastructure Lifecycle

每種正式支持的 Deployment Profile 都應具備對應的生命周期管理方案。

包括：

- Initial Deployment。
- Configuration Validation。
- Security Validation。
- Version Upgrade。
- Dependency Upgrade。
- Migration。
- Backup。
- Restore。
- Drift Detection。
- Rollback。
- Decommissioning。

Infrastructure Upgrade 不得默認刪除現有 Vault。

Destructive Operation 必須要求明確確認。

需要防止：

- Accidental Database Replacement。
- Accidental Backup Deletion。
- Uncontrolled Resource Recreation。
- Secret Leakage through Deployment State。
- Downgrade to Vulnerable Release。
- Loss of Deployment Trust after Upgrade。

IaC State、Infrastructure Metadata 和 Vault Data 應具備明確的管理邊界。

---

# 29. Backend Architecture

Backend 建議使用 Java 21 LTS。

採用 Modular Monolith 和 Hexagonal Architecture。

第一階段不需要拆分大量 Microservices。

## 29.1 Backend Responsibilities

- Identity Integration。
- Device Authentication。
- Device Authorization。
- Device Registry。
- Device Enrollment。
- Encrypted Vault CRUD。
- Record Version Management。
- Backup Management。
- Security Event Management。
- Deployment Metadata。
- Protocol Compatibility。

Backend 不負責 Vault Decryption。

## 29.2 Provider-independent Business Logic

Backend Domain 和 Application Layer 不應直接依賴特定 Cloud Provider。

通過清晰的 Port / SPI 和 Adapter 支持不同部署環境。

| Port | AWS Adapter | Self-hosted Adapter |
|---|---|---|
| Identity Integration | Cognito | Keycloak |
| Vault Repository | DynamoDB | PostgreSQL |
| Device Repository | DynamoDB | PostgreSQL |
| Backup Storage | S3 | Filesystem / S3-compatible |
| Notification Provider | SES / SMS Service | SMTP / Optional Provider |
| Runtime Entry | Lambda | Container HTTP Runtime |
| Operational Events | CloudWatch | Protected Local Monitoring |

不同 Adapter 必須提供等價的安全語義，而不只是相同的 Java Interface。

尤其需要驗證：

- Atomic Initialization。
- Conditional Write。
- Record Version Conflict。
- Device Revocation。
- Authorization Enforcement。
- Data Integrity。
- Transaction Semantics。

不得因為某個 Storage Provider 不支持相同操作，就靜默降低安全要求。

## 29.3 API Scope

MVP 只提供 Client Operations 所需的 Internal Protocol。

不提供：

- Third-party Plaintext Credential API。
- Machine-to-Machine Vault Access。
- CI/CD Secrets Injection。
- Service Account Secret Retrieval。
- Public Developer SDK。
- Generic Enterprise Secrets Management。

Internal Protocol 可以公開審計。

開源客戶端無法阻止第三方自行實現兼容 Client。

因此 Security Model 必須建立於身份、設備及密碼學授權，而不是信任某個 App Name、User-Agent 或秘密 Client ID。

---

# 30. High-level Technology Stack

以下為當前候選技術基線。

| Component | Technology |
|---|---|
| Cryptographic Core | Rust |
| Cryptographic Libraries | RustCrypto |
| Shared Client Logic | Rust |
| Browser Extension | WXT + TypeScript + React |
| Browser Binding | WebAssembly + wasm-bindgen |
| Desktop UI | Flutter + Dart |
| Mobile UI | Flutter + Dart |
| Flutter Binding | flutter_rust_bridge |
| Apple Native Integration | Swift |
| Android Native Integration | Kotlin |
| Backend | Java 21 LTS |
| Cloud-native AWS Runtime | AWS Lambda |
| Self-hosted Runtime | Java HTTP Container |
| AWS Identity | Amazon Cognito |
| Self-hosted Identity | Keycloak |
| AWS Storage | DynamoDB |
| Self-hosted Storage | PostgreSQL |
| AWS IaC | CloudFormation |
| Azure IaC | ARM / Bicep（Future） |
| Additional IaC | OpenTofu（Optional） |
| Self-hosted Deployment | Docker Compose |
| Kubernetes Deployment | Helm + K3s / Kubernetes |
| VPS Marketplace | Packer + cloud-init |
| Enrollment Portal | React + TypeScript |
| Protocol | OpenAPI + JSON Schema |
| Website | Astro + Starlight |
| CI/CD | GitHub Actions |
| Repository Strategy | Monorepo |

任何具體 Library Version、Transitive Dependency、License 和安全維護狀態都需要在引入前完成審查。

不要求不同部署環境採用完全相同的基礎設施技術，但要求安全行為和產品協議保持一致。

---

# 31. Module Architecture

Kagishiro 採用 Monorepo。

以下為更新後的 Logical Module Design。

Logical Module 不代表每一個 Module 都必須部署為獨立 Process 或 Container。

## 31.1 kagishiro-core

Pure Rust Security Library。

職責：

- Cryptography。
- Key Management。
- Vault Encryption。
- Device Trust。
- Key Provisioning。
- Recovery Cryptography。
- Vault Format。
- Sensitive Memory。

不得依賴 Cloud Provider、Database、UI Framework 或 Backend Runtime。

## 31.2 kagishiro-protocol

共享規範：

- API Contract。
- Vault Data Format。
- Cryptographic Specification。
- Device Protocol。
- Enrollment Protocol。
- Deployment Contract。
- Error Codes。
- Version Compatibility。
- Test Vectors。

不屬於 Runtime Service。

## 31.3 kagishiro-client

共享 Client Application Logic。

職責：

- Authentication。
- Session。
- Vault Operations。
- Device Management。
- Enrollment。
- Recovery。
- Transport。
- Backend Communication。
- Platform-independent Business Logic。

## 31.4 kagishiro-platform

平台適配。

職責：

- Browser API。
- Native OS Integration。
- Secure Storage。
- Device Key Protection。
- Clipboard。
- Biometric Authentication。
- System Lock。
- Platform Capability Detection。

## 31.5 kagishiro-extension

主要 Browser Client。

支持 Chromium 和 Firefox。

職責：

- Independent Vault Client。
- AutoFill。
- AutoSave。
- AutoUpdate。
- Credential Management。
- Device Enrollment。
- Browser Security Boundary。
- WASM Integration。

## 31.6 kagishiro-app

基於 Flutter 的 Desktop / Mobile Application。

主要提供更完善的 Vault Management Experience 及移動端原生整合。

不阻塞 Browser Extension MVP。

## 31.7 kagishiro-server

Backend Domain、Application Layer 及 Provider Adapter。

負責：

- Authentication Integration。
- Authorization。
- Device Registry。
- Encrypted Storage。
- Enrollment Service。
- Backup。
- Audit Events。

不得具備 Vault 解密能力。

## 31.8 kagishiro-enrollment

Tenant-hosted Enrollment Portal 及相關業務能力。

職責：

- Owner Verification。
- Bootstrap。
- Device Invitation。
- QR Code。
- Pairing。
- Registration Status。
- Security Notification。

可以與 Backend 共用部署制品。

## 31.9 kagishiro-network

Network Connectivity 和 Access Protection。

職責：

- Network Provider Abstraction。
- Private Network Integration。
- Reverse Tunnel Integration。
- Gateway Configuration。
- TLS Configuration。
- Network Access Control。
- Exposure Validation。
- Connectivity Diagnostics。
- Gateway Bypass Prevention。

不自行發明 VPN、NAT Traversal 或 Relay Cryptographic Protocol。

不強制每種 Deployment 都運行額外的 Network Service。

## 31.10 kagishiro-infra

基礎設施定義。

包含：

- AWS CloudFormation。
- Future Azure Infrastructure。
- Future GCP Infrastructure。
- Docker Compose。
- Kubernetes Helm Charts。
- VPS Marketplace Definitions。
- Deployment Contract。
- Resource Policies。
- Migration。
- Infrastructure Validation。

## 31.11 kagishiro-security

跨組件安全治理和驗證能力。

包含：

- Security Constitution。
- Threat Models。
- Security Baselines。
- Policy-as-Code。
- Infrastructure Admission Policies。
- Security Test Specifications。
- Exposure Validation。
- Security Compliance Matrix。
- Release Security Criteria。

不應強制設計為獨立常駐 Runtime Service。

## 31.12 kagishiro-release

負責軟件供應鏈及發布。

包含：

- Artifact Build。
- Artifact Packaging。
- Signature。
- Integrity Verification。
- SBOM。
- Provenance。
- Container Image Distribution。
- CloudFormation Artifact Distribution。
- Browser Store Distribution。
- Marketplace Image Distribution。

## 31.13 kagishiro-cli

進階部署和管理工具。

職責：

- Infrastructure Validation。
- Upgrade。
- Diagnostics。
- Migration。
- Backup Administration。
- Restore。
- Decommissioning。

不屬於普通 Browser Client 的必要依賴。

## 31.14 kagishiro-website

獨立公共網站。

包含：

- Product Introduction。
- Documentation。
- One-click Deployment Entry。
- Downloads。
- Blog。
- Security Advisories。
- Advertising。
- Sponsorship。
- Enterprise Services。

不與用戶 Vault Backend 建立中央運行時依賴。

## 31.15 Removal of Mandatory Setup Module

v0.1 的 kagishiro-setup 不再是 AWS Cloud-native MVP 的必要 Module。

未來如果 Self-hosted Deployment 需要本地 Setup Wizard，可以重新評估其必要性。

---

# 32. Module Dependency Principles

以下是強制性的架構方向：

- Core 不依賴 UI、Backend 或 Cloud SDK。
- Client 依賴 Core 和 Protocol。
- Platform-specific Capability 通過 Adapter 提供。
- Extension 和 App 可以獨立運行。
- Server 不依賴具有 Vault 解密能力的 Client Module。
- Server 只執行必要的 Public-key Verification 和 Protocol Validation。
- Network Integration 不處理 Vault 明文。
- Infra 不管理 Vault 解密密鑰。
- Enrollment Portal 不接觸 Master Password。
- Website 不接觸用戶 Deployment Information。
- Release System 不具有用戶 Infra 管理權限。
- Security Module 提供跨組件安全規範及驗證。

不得為了減少 Module 數量而破壞上述 Trust Boundary。

---

# 33. Software Supply Chain Security

BYOI 降低了集中式 Backend 被攻陷後同時影響大量用戶的風險。

所有用戶仍然可能依賴相同的：

- Source Code。
- Dependency。
- CI/CD。
- Browser Extension Package。
- Desktop Installer。
- Container Image。
- Infrastructure Template。
- Release Bucket。

因此 Software Supply Chain 是共同的高風險攻擊面。

## 33.1 Required Controls

- Source Code Review。
- Protected Repository。
- Restricted Release Permissions。
- Dependency Version Locking。
- Dependency Integrity Verification。
- Dependency Vulnerability Scanning。
- Secret Detection。
- SBOM。
- License Compliance。
- Artifact Signing。
- Build Provenance。
- Version-pinned Deployment Artifact。
- Reproducible Build as a Goal。
- Responsible Vulnerability Disclosure。

## 33.2 Release Identity Protection

需要區分：

- Development Identity。
- Repository Administration。
- Build Execution Identity。
- Release Signing Identity。
- Publishing Identity。

普通 Development Credential 失陷後，不應自動獲得所有正式發布權限。

## 33.3 Third-party Code

不得：

- 任意引入來源不明的依賴。
- 使用未經審查的遠程執行代碼。
- 從 CDN 動態下載 Cryptographic Core。
- 在 Client 內嵌長期 Cloud Administrator Credential。
- 直接複製授權不兼容的第三方密碼管理器代碼。

## 33.4 Artifact Trust

Release Signature 和 Integrity Verification 必須具有可信的 Trust Anchor。

不能僅依靠與 Artifact 位於同一個、可能同時被攻陷的下載地址所提供的自我聲明 Checksum。

對於尚未具備相應安全能力的分發渠道，必須明確記錄其限制和補償控制。

---

# 34. Open-source License Compliance

Kagishiro 應保持真正的開源產品屬性。

優先採用：

- Apache-2.0。
- MIT。
- BSD-2-Clause。
- BSD-3-Clause。
- ISC。
- 其他經過審查的 Permissive License。

以下授權應進行具體使用方式審查：

- MPL。
- EPL。
- LGPL。
- GPL with applicable exceptions。
- 其他 Copyleft License。

默認避免引入：

- 未經審查的 Strong Copyleft Dependency。
- Source-available Commercial Restriction。
- BSL。
- SSPL。
- Non-commercial License。
- Unknown License。
- 不必要的 Proprietary SDK。

這不代表 GPL 或 AGPL 不是開源協議。

這是 Kagishiro 為保持分發方式及商業合作靈活性而設定的依賴政策。

必須考慮實際分發方式，而不是僅查看頂級 Repository 的 LICENSE。

應建立：

- SPDX License Policy。
- Dependency License Allowlist。
- Transitive Dependency Review。
- Third-party Notices。
- SBOM。
- Copyright Attribution。
- Contributor Governance。
- CLA / DCO Decision。
- Trademark Policy。

使用 AWS Managed Services、Apple SDK、Browser Runtime 或其他非完全開源的運行環境，不代表 Kagishiro 自身失去開源屬性。

需要明確區分：

- Kagishiro Source Code Licensing。
- Dependency Licensing。
- Cloud Service Terms。
- Runtime Distribution Terms。

開源授權不等於免除所有法律、隱私、產品責任和安全合規義務。

---

# 35. Threat Model

Kagishiro 必須假設攻擊者可以取得完整 Source Code 和 Protocol Specification。

以下為需要驗證的安全目標。

| Threat Scenario | Expected Security Property |
|---|---|
| Internet-wide Port Scanning | Private Backend 不應直接暴露 |
| Service Fingerprinting | 盡量減少產品特有的未授權響應 |
| Backend URL Discovered | 不能因此取得 Vault 明文 |
| API Path Discovered | 不能因此繞過授權 |
| Deployment Configuration Copied | 不能因此獲得解密能力 |
| Enrollment QR Code Copied | 不能直接取得 Vault Key |
| Email Verification Link Stolen | 不能直接解密 Vault |
| Identity Account Compromised | 不能單憑帳戶控制解密 Vault |
| Bearer Token Stolen | 不能單憑 Token 冒充完整 Device Identity |
| Malicious Device Registration | 不應自動取得 Vault Key |
| Database Exfiltration | Vault Data 仍然保持加密 |
| Backup Exfiltration | Backup 不能單憑密文被直接解密 |
| Runtime Identity Compromised | 不應直接暴露 Vault 明文 |
| Cloud Administrator Compromised | 不應單憑雲端持有資料解密現有 Vault |
| Host Administrator Compromised | 不應單憑服務端文件解密 Vault |
| Record Substitution | Client 應驗證數據完整性 |
| Malicious Backend Rollback | 應具備適當的檢測或防護 |
| Unauthorized Browser Message | 不應觸發任意解密 |
| Malicious Website | 不應取得其他 Origin 的 Credential |
| Device Revocation | 阻止後續正常訪問 |
| Local File Scanning | 不應找到持久化密碼明文 |
| Public Gateway Flooding | 盡可能限制資源消耗 |
| Email / SMS Abuse | 限制通知資源及費用消耗 |
| Infrastructure Drift | 應檢測重大安全配置變化 |
| Release Artifact Tampering | 應拒絕不可信制品 |
| Official Website Unavailable | 已部署產品應可獨立運行 |

## 35.1 Security Limitations

以下情況不能提供絕對安全保證：

- 操作系統完全被攻陷。
- 已解鎖 Client Runtime 被控制。
- 攻擊者掌握完整解密材料。
- 客戶端正式發布制品被植入惡意代碼。
- 用戶主動向釣魚網站提供密碼。
- 目標網站在 AutoFill 後讀取密碼。
- 惡意程序監控 Clipboard 或 Keyboard。
- Infrastructure Owner 惡意刪除資源。
- ISP、Gateway 或 Relay 觀測必要 Network Metadata。
- 攻擊流量超出部署環境防禦能力。
- 所有獨立 Backup 和 Recovery Material 同時遺失。

服務端失陷下的數據 Confidentiality、Integrity 和 Availability 是不同的安全屬性。

不能因為服務端無法直接解密 Vault，就宣稱整個系統在服務端失陷後仍然完全安全。

---

# 36. Security Standards & Verification Framework

Kagishiro 應建立 Security Compliance Matrix。

候選參考標準包括：

| Standard | Scope |
|---|---|
| OWASP ASVS | Web and Backend Security |
| OWASP API Security | API Security |
| OWASP SAMM | Software Security Maturity |
| NIST SSDF | Secure Software Development Lifecycle |
| NIST Digital Identity Guidelines | Authentication and Identity |
| CIS Benchmarks | Infrastructure and Container Security |
| SLSA | Software Supply Chain |
| OWASP MASVS | Future Mobile Applications |
| Applicable Password Manager Security Standards | Password Manager-specific Security |

Web Application 和 Backend 應以 OWASP ASVS Level 3 的適用要求作為高安全設計目標。

對不適用的要求應記錄原因。

具體標準版本、適用範圍及控制要求需要在後續安全規範中核查。

採用某項標準作為參考不代表已通過認證。

---

# 37. Security Release Gate

Kagishiro 不應將 Security Review 視為普通 Optional Test。

正式發布必須通過適用的 Security Release Gate。

## 37.1 Infrastructure Security

- IaC Security Validation。
- IAM Least Privilege Verification。
- Network Exposure Test。
- Gateway Bypass Test。
- IPv4 / IPv6 Exposure Test。
- Default Configuration Test。
- Drift Detection Test。
- Destructive Operation Protection。

## 37.2 Cryptographic Security

- Cryptographic Test Vectors。
- Cross-platform Interoperability。
- Key Lifecycle Verification。
- Nonce Management Verification。
- Key Separation Verification。
- Replay Protection。
- Record Substitution Protection。
- Rollback Risk Assessment。
- Independent Cryptographic Review。

## 37.3 Identity and Enrollment Security

- Authentication Bypass Test。
- Device Authorization Bypass Test。
- First Device Initialization Abuse Test。
- Enrollment Replay Test。
- Malicious Key Substitution Test。
- Token Theft Scenario。
- Device Revocation Test。
- Recovery Abuse Test。

## 37.4 Browser Client Security

- Malicious Website Test。
- Origin Validation Test。
- iframe Security Test。
- Unauthorized Message Test。
- Extension Permission Audit。
- Sensitive Data Persistence Test。
- Session Lifecycle Test。
- Browser Restart Test。
- Browser Update Test。
- Clipboard Risk Assessment。

## 37.5 Network and Availability Security

- Unauthorized Request Handling。
- Service Fingerprinting Assessment。
- Error Information Disclosure Test。
- Public Exposure Assessment。
- Rate Limiting Test。
- Resource Exhaustion Test。
- DDoS Mitigation Assessment。
- Economic DoS Assessment。
- Emergency Lockdown Test。

安全測試應在經過授權及隔離的測試環境中進行。

## 37.6 Recovery Security

- Backup Restoration Test。
- Lost Device Recovery Test。
- Infrastructure Migration Test。
- Lost Infrastructure Recovery Test。
- Key Rotation Test。
- Recovery Material Validation。

## 37.7 Supply Chain Security

- Dependency Vulnerability Scan。
- License Compliance。
- SBOM。
- Artifact Integrity Verification。
- Build Provenance。
- Signing Validation。
- Release Permission Review。
- Independent Penetration Test。

## 37.8 Release Blocking Policy

存在未修復的 Critical 或 High-risk Security Vulnerability 時，原則上不得發布 Production-ready Release。

未完成必要安全驗證的版本應標註：

- Experimental。
- Development Preview。
- Not for production secrets。

不得將開發期間可運行的 POC 等同於可以安全保存真實銀行賬戶、企業憑證及其他重要秘密的產品。

Independent Security Audit 是正式 Production-ready Release 的目標及必要驗收條件，不得僅用 AI Review 或自動化掃描代替。

---

# 38. MVP Scope

MVP 應優先完成一套功能相對精簡、完整且具備必要安全能力的密碼管理器。

## 38.1 Mandatory Product Features

| Feature | Priority |
|---|---|
| AWS Native One-click Deployment | P0 |
| Infrastructure Security Validation | P0 |
| Protected Network Gateway | P0 |
| Encrypted Vault Backend | P0 |
| Tenant-hosted Enrollment Portal | P0 |
| First Device Bootstrap | P0 |
| Additional Device Enrollment | P0 |
| User Authentication and MFA | P0 |
| Device Cryptographic Authorization | P0 |
| Master Password Unlock | P0 |
| Client-side Encryption | P0 |
| Credential CRUD | P0 |
| Credential Search | P0 |
| Password Generation | P0 |
| AutoFill | P0 |
| AutoSave Prompt | P0 |
| AutoUpdate Prompt | P0 |
| Copy Password | P0 |
| Automatic Vault Lock | P0 |
| Device Revocation | P0 |
| Encrypted Backup and Recovery | P0 |
| Chrome Extension | P0 |
| Firefox Extension | P0 |
| Edge / Brave Compatibility | P0 |
| Error Sanitization | P0 |
| DDoS / Economic DoS Controls | P0 |
| Secure Release Distribution | P0 |
| Security Documentation | P0 |

## 38.2 Architectural Support Required from Day 1

即使下列部署方式不在第一個 Production Release 中實現，其架構兼容性應在 Day 1 納入設計：

- Docker Compose Self-hosting。
- Kubernetes Deployment。
- NAS / PC / Mac Hosting。
- Private Overlay Network。
- Outbound-only Tunnel。
- Additional Cloud Provider Adapter。
- Cross-deployment Migration。

這些擴展方向不得迫使未來重寫核心 Vault Format、Cryptographic Protocol 或 Device Trust Protocol。

## 38.3 Deferred Product Features

- Full Desktop Application。
- Mobile Application。
- Safari Extension。
- Linux Desktop Client。
- Azure Native Deployment。
- GCP Native Deployment。
- VPS Marketplace Listing。
- Advanced Kubernetes HA。
- Offline Vault Cache。
- TOTP。
- Passkey。
- Family Vault Sharing。
- Enterprise SSO。
- Enterprise RBAC。
- Organization Management。
- Advanced Password Health Analysis。
- Enterprise Audit Dashboard。

## 38.4 Explicitly Out of Scope

- Centralized SaaS Vault。
- Centralized Deployment Registry。
- Centralized Authentication。
- Mandatory Desktop Client。
- Web Vault。
- General-purpose Secret Management。
- Machine-to-Machine Secret Retrieval。
- Mandatory Subscription。
- Mandatory Vendor-operated Relay。
- Remote Management Backdoor。
- Core Security Feature Paywall。

---

# 39. Non-functional Requirements

| ID | Requirement |
|---|---|
| NFR-001 | Secure by Design |
| NFR-002 | Secure by Default |
| NFR-003 | Private by Default |
| NFR-004 | Fail Closed |
| NFR-005 | Zero-Knowledge Architecture |
| NFR-006 | Explicit Device Authorization |
| NFR-007 | No Centralized Runtime Dependency |
| NFR-008 | Provider-independent Client Protocol |
| NFR-009 | Cross-platform Cryptographic Compatibility |
| NFR-010 | Minimal Sensitive Data Footprint |
| NFR-011 | Encrypted Backup and Recovery |
| NFR-012 | Deployment Reproducibility |
| NFR-013 | Infrastructure Portability |
| NFR-014 | Protocol Version Compatibility |
| NFR-015 | Operational Security Monitoring |
| NFR-016 | Infrastructure Drift Detection |
| NFR-017 | Service Fingerprint Minimization |
| NFR-018 | Resource Consumption Protection |
| NFR-019 | Economic DoS Mitigation |
| NFR-020 | Software Supply Chain Integrity |
| NFR-021 | Open-source License Compliance |
| NFR-022 | Security Auditability |
| NFR-023 | No Mandatory Telemetry |
| NFR-024 | User-controlled Infrastructure Upgrade |
| NFR-025 | Independent Disaster Recovery |
| NFR-026 | Security Verification before Production Release |

具體 Performance、Availability、Resource Consumption 和 Cost Budget 指標需要經過 Architecture POC 後正式量化。

不能在未經測試的情況下宣稱達到了特定性能或可用性水平。

---

# 40. Architecture Acceptance Criteria

整體架構應滿足以下驗收目標：

1. Browser Extension 可以不依賴 Desktop App 獨立使用。
2. AWS 部署不需要本地 Installer 或手動輸入 Cloud Access Key。
3. 普通用戶不需要自行編寫 IAM Policy 才能安全部署。
4. 所有 Deployment 由用戶自己控制。
5. 不存在 Kaname 中央 Deployment Registry。
6. 所有 Credential Data 在上傳前完成加密。
7. Backend 不具備獨立解密 Vault 的能力。
8. 所有設備具備獨立授權機制。
9. 配置文件或 Enrollment URL 被複製不等於 Vault 洩露。
10. 首次初始化不能被第一個陌生訪客搶佔。
11. Database 和 Internal Backend 不默認暴露公網。
12. 未授權請求不能取得底層異常及敏感 Infrastructure Information。
13. 不得存在繞過 Security Gateway 的備用訪問入口。
14. Self-hosted Network Architecture 支持不公開 Origin Port 的遠程訪問模式。
15. Public Gateway 被發現後，安全模型仍然成立。
16. 新增 Cloud Provider 不需要重寫 Browser Extension 核心邏輯。
17. 新增 Client Platform 不需要重寫 Vault Backend Domain。
18. 更換 UI Framework 不需要重寫 Cryptographic Specification。
19. 用戶可以獨立進行 Backup、Recovery 和 Migration。
20. 官方網站停止運營，不影響已部署系統的正常運行。
21. 廣告腳本不能接觸任何 Vault 或 Enrollment Information。
22. 正式發布制品具備可驗證的完整性。
23. 默認部署的安全配置具備可驗證的安全基準。
24. 所有正式版本均遵守 Security Release Gate。
25. 安全需求不能因開發進度、成本或商業目的被靜默取消。

---

# 41. Outstanding Architecture Decisions

以下事項尚未完成最終決策。

AI Agent 不得自行將候選方案視為已確認的安全實現。

| Topic | Required Clarification |
|---|---|
| Cryptographic Protocol | Master Password、Secret Key、Vault Key 完整關係 |
| Device Trust | Device Key、Proof of Possession、Secure Key Provisioning |
| Initial Trust Bootstrap | AWS 及 Self-hosted 的首次信任建立方式 |
| Deployment Identity | Trust Anchor、Identity Binding、Migration |
| Browser Key Protection | Browser Private Key 保護及文件複製風險 |
| Browser Session | Chromium / Firefox Runtime Lifecycle |
| OIDC | Cognito、Keycloak、OAuth Callback |
| Token Binding | DPoP 或其他標準設備驗證機制的兼容性 |
| Enrollment | Invitation、QR Code、Email Link、Approval |
| Cloud Gateway | REST API、HTTP API、WAF、Edge Protection |
| Network Access | 各部署環境的 Default Network Mode |
| Private Overlay | 自託管控制平面、Client Dependency、ACL |
| Reverse Tunnel | Gateway Trust、Origin Protection、第三方依賴 |
| TLS | Public Domain、Private Domain、Certificate Lifecycle |
| DDoS | 各 Deployment Profile 的防禦能力和限制 |
| Economic DoS | 實際雲服務成本控制 |
| Error Handling | 各 Gateway、Identity Provider 和 Backend 的錯誤策略 |
| Metadata Leakage | 可見 Metadata 的最小範圍 |
| Record Integrity | Replay、Rollback、Record Substitution |
| Key Rotation | Master Password Change、Device Revocation、Vault Rekey |
| Recovery | 所有設備失去後的 Cryptographic Recovery |
| Search | No Persistent Cache 下的 Client-side Search |
| AutoFill | Origin、Subdomain、Frame Matching Policy |
| AutoSave | Form Detection 和 Submission Result |
| Self-hosted Runtime | 最低資源要求、NAS / PC / Mac Compatibility |
| Infrastructure Admission | 各 Provider 可以強制執行的安全配置 |
| Drift Detection | 關鍵配置違規的檢測及處理 |
| Artifact Distribution | CloudFormation 跨帳戶及跨 Region 分發 |
| Marketplace | 審核要求、首次啟動和 Image Security |
| License Compliance | 固定版本及 Transitive Dependencies |
| Security Audit | 審計範圍、驗收標準和修復流程 |

上述事項屬於後續 Architecture Design 和 Security Specification 的重點。

---

# 42. Final Project Definition

Kagishiro 是一個完全開源、以 Browser Extension 為主要客戶端、採用 BYOI 和 Zero-Knowledge Architecture 的密碼管理系統。

用戶可以選擇：

- 自己的公有雲。
- 自己的 VPS。
- 自己的 NAS。
- 自己的 PC。
- 自己的 Mac。
- 自己的 Kubernetes Infrastructure。

Kagishiro 不負責集中保存用戶的密碼。

Kagishiro 不維護所有用戶的部署地址。

Kagishiro 不掌握用戶的 Vault Key。

Kagishiro 不提供中央管理 Backdoor。

Kagishiro 的核心競爭力不是單純免費或開源，而是：

- Data Ownership。
- Infrastructure Ownership。
- Cryptographic Sovereignty。
- Explicit Device Trust。
- Secure-by-default Deployment。
- Private-by-default Network Architecture。
- Open and Auditable Security Design。
- End-to-End Cybersecurity。
- Independent Recovery。
- No Centralized Vault。

即使攻擊者知道 Kagishiro 的全部源代碼、API、通信協議和部署架構，產品的核心安全模型仍然必須成立。

Kagishiro 不追求不可驗證的絕對安全聲明，而追求可設計、可測試、可審計、可持續維護的高安全標準。

**Security is a prerequisite, not a feature.**

---

# 43. Instructions for the Receiving AI Agent

請完整閱讀並理解本文檔。

當前階段只需要：

1. 建立完整的 Project Context。
2. 理解產品的核心目標。
3. 理解不同 Deployment Profile。
4. 理解 Module Responsibility。
5. 理解 Client、Backend 和 Infrastructure 之間的 Trust Boundary。
6. 理解 Security Constitution。
7. 識別 Requirements 之間的實質衝突。
8. 識別尚未確定的 Architecture Decision。
9. 區分安全設計目標與已驗證安全能力。
10. 確保後續工作不會違反本文檔的核心原則。

不要開始開發。

不要生成源代碼。

不要生成 IaC Template。

不要初始化 Repository。

不要生成工程骨架。

不要生成 Database Schema。

不要自行引入新框架或依賴。

不要為了縮短開發周期而降低安全要求。

不要將安全功能推遲至普通功能完成之後。

請在完成理解後，輸出：

- Project Understanding Summary。
- Confirmed Architecture Principles。
- Identified Requirement Conflicts。
- Critical Outstanding Architecture Decisions。
- Security Risks Requiring Further Design。

之後等待下一個獨立的 Requirement Specification、Security Architecture 或 System Architecture Task。

**End of Project Context v0.2.**
