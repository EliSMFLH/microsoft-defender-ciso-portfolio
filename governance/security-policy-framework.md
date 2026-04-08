# Security Policy Framework

## Purpose

This framework establishes the baseline security policies for an organization leveraging the Microsoft Defender ecosystem. Each policy maps to enforceable technical controls within the Microsoft security stack.

## Policy Structure

Each policy includes:
- **Policy Statement**: What is required
- **Technical Control**: How it is enforced via Microsoft tools
- **Monitoring**: How compliance is measured
- **Exception Process**: How deviations are handled

---

## 1. Endpoint Security Policy

### 1.1 Endpoint Protection
**Policy**: All corporate endpoints must have Microsoft Defender for Endpoint active with real-time protection enabled.

**Technical Controls**:
- Intune compliance policy: MDE sensor must be active and reporting
- MDE security baseline applied via Intune configuration profile
- Tamper protection enabled to prevent local disabling of Defender

**Monitoring**:
- Defender for Endpoint Device Inventory dashboard
- Intune compliance reports (non-compliant devices flagged within 24 hours)
- Sentinel analytics rule: alert on devices not reporting for >48 hours

### 1.2 Attack Surface Reduction
**Policy**: ASR rules must be enabled in block mode on all managed Windows endpoints.

**Technical Controls**:
- ASR rules deployed via Intune security baselines
- Minimum rule set: block credential stealing from LSASS, block executable content from email, block Office macro code, block untrusted/unsigned processes from USB

**Monitoring**:
- ASR rule audit events reviewed weekly
- Exclusions require security team approval and documented business justification

### 1.3 Vulnerability Management
**Policy**: Critical vulnerabilities must be remediated within 72 hours. High within 14 days. Medium within 30 days.

**Technical Controls**:
- Defender TVM provides risk-based vulnerability prioritization
- Intune compliance policy: OS version must be within N-1 of current release
- Automated security update rings via Windows Update for Business

**Monitoring**:
- TVM exposure score tracked weekly in executive dashboard
- Overdue vulnerabilities escalated to asset owners and CISO

---

## 2. Identity and Access Policy

### 2.1 Multi-Factor Authentication
**Policy**: MFA is required for all user authentication to cloud resources. Privileged accounts require phishing-resistant MFA (FIDO2 or Windows Hello for Business).

**Technical Controls**:
- Conditional Access policy CA-001: require MFA for all cloud apps
- Conditional Access policy CA-007: require phishing-resistant MFA for admin roles
- Security defaults disabled (replaced by explicit Conditional Access policies)

**Monitoring**:
- MFA registration report (target: 100% of active users)
- Sign-in logs filtered for single-factor authentications (should be zero)

### 2.2 Privileged Access Management
**Policy**: Privileged roles must use just-in-time (JIT) activation with approval workflows. Standing admin access is prohibited.

**Technical Controls**:
- Entra ID Privileged Identity Management (PIM) for all admin roles
- Maximum activation duration: 8 hours
- Require approval for Global Admin and Security Admin activation
- Require justification for all role activations

**Monitoring**:
- PIM audit logs forwarded to Sentinel
- Monthly access review of privileged role assignments
- Alert on permanent (non-PIM) privileged role assignments

### 2.3 Legacy Authentication
**Policy**: Legacy authentication protocols are blocked. No exceptions.

**Technical Controls**:
- Conditional Access policy CA-002: block legacy authentication for all users
- Exchange Online: disable IMAP, POP3, SMTP AUTH per mailbox
- Authentication methods policy: disable SMS sign-in

**Monitoring**:
- Sign-in logs: filter for legacy auth attempts (should show blocked only)

---

## 3. Data Protection Policy

### 3.1 Data Classification
**Policy**: All organizational data must be classified using sensitivity labels. Labels determine encryption, access, and sharing controls.

**Classification Levels**:
| Label | Description | Controls |
|---|---|---|
| Public | Freely shareable | No restrictions |
| Internal | Business use only | External sharing blocked by default |
| Confidential | Sensitive business data | Encrypted, restricted sharing, no print/copy for external |
| Highly Confidential | Regulated or critical data | Encrypted, no forwarding, watermarked, access logged |

**Technical Controls**:
- Microsoft Purview sensitivity labels with auto-labeling policies
- Default label: "Internal" applied if no label selected
- DLP policies prevent sharing of Confidential/Highly Confidential to external recipients

### 3.2 Data Loss Prevention
**Policy**: Sensitive data must not leave the organization via email, Teams, SharePoint, or endpoint transfer without authorization.

**Technical Controls**:
- DLP policies in Microsoft Purview covering Exchange, Teams, SharePoint, OneDrive
- Endpoint DLP: block copy to USB, print, and upload to personal cloud for labeled content
- Defender for Cloud Apps: file policies scan connected SaaS apps for sensitive content

---

## 4. Email Security Policy

### 4.1 Anti-Phishing
**Policy**: All inbound email is subject to advanced anti-phishing, safe attachment detonation, and safe link scanning.

**Technical Controls**:
- MDO anti-phishing policy: impersonation protection for VIPs and domains
- Safe Attachments: dynamic analysis (detonation) for all attachments
- Safe Links: URL rewriting with time-of-click protection
- Zero-hour Auto Purge (ZAP): retroactive removal of threats discovered post-delivery

### 4.2 External Email
**Policy**: Emails from external senders must display a visual warning banner. Reply-all to large external distribution lists requires confirmation.

---

## 5. Cloud Security Policy

### 5.1 Cloud Posture Management
**Policy**: All Azure subscriptions and connected AWS/GCP accounts must have Defender for Cloud enabled with enhanced security features.

**Technical Controls**:
- CSPM tier enabled across all subscriptions
- CWP enabled for servers, databases, containers, storage, Key Vault
- Security recommendations with >90% compliance target
- Attack path analysis reviewed weekly

### 5.2 DevOps Security
**Policy**: CI/CD pipelines must include security scanning. Infrastructure as Code templates must pass policy checks before deployment.

**Technical Controls**:
- Defender for DevOps connected to Azure DevOps/GitHub
- IaC scanning for Terraform/ARM/Bicep templates
- Container image scanning before registry push
- Secret scanning in code repositories

---

## Exception Process

1. **Request**: Submit exception request with business justification, risk assessment, compensating controls, and requested duration
2. **Review**: Security team evaluates risk and compensating controls
3. **Approval**: CISO approval required for High/Critical risk exceptions
4. **Documentation**: Exception logged in risk register with expiration date
5. **Monitoring**: Compensating controls verified monthly
6. **Expiration**: Exceptions auto-expire; renewal requires fresh justification
