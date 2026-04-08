# Zero Trust Architecture with Microsoft Defender

## Purpose

This document outlines a Zero Trust security architecture leveraging Microsoft Defender, Entra ID, and Intune. The design follows the principle of "never trust, always verify" across all access decisions.

## Zero Trust Pillars

### 1. Identity Verification

**Components**: Entra ID, Defender for Identity, Entra ID Protection

**Implementation**:
- All authentication flows route through Entra ID as the centralized identity provider
- Conditional Access policies enforce MFA based on sign-in risk level
- Defender for Identity monitors on-premises Active Directory for credential compromise
- Entra ID Protection calculates real-time user and sign-in risk scores

**Policy Matrix**:

| Risk Level | Action | MFA Required | Session Limit |
|---|---|---|---|
| No risk detected | Allow | Per policy baseline | 12 hours |
| Low risk | Allow | Required | 4 hours |
| Medium risk | Allow with MFA | Required + re-auth | 1 hour |
| High risk | Block / Force password reset | N/A | N/A |

**Conditional Access Policy Design**:
- **CA-001**: Require MFA for all users accessing cloud apps
- **CA-002**: Block legacy authentication protocols
- **CA-003**: Require compliant device for corporate resource access
- **CA-004**: Block access from high-risk sign-in locations
- **CA-005**: Require app protection policy for mobile access
- **CA-006**: Session controls for unmanaged devices (limited web-only access)
- **CA-007**: Require phishing-resistant MFA for privileged roles

### 2. Device Compliance

**Components**: Defender for Endpoint, Intune, Conditional Access

**Implementation**:
- Devices must be Intune-enrolled and compliant to access corporate resources
- Defender for Endpoint risk score feeds into Conditional Access as a compliance signal
- ASR rules enforce application control and exploit protection
- Device compliance policies enforce encryption, OS version, and threat level

**Device Trust Levels**:

| Trust Level | Requirements | Access Granted |
|---|---|---|
| **Managed + Compliant** | Intune enrolled, MDE active, compliant, low risk | Full access |
| **Managed + Non-Compliant** | Intune enrolled, compliance violation | Limited access, remediation required |
| **Unmanaged + Known** | BYOD, registered in Entra | Web-only via App Control, no download |
| **Unmanaged + Unknown** | No device registration | Block or external collaboration only |

### 3. Network Segmentation

**Components**: Azure Firewall, NSGs, Private Endpoints, Defender for Cloud

**Implementation**:
- Micro-segmentation through Azure NSGs and application security groups
- Private endpoints for all PaaS services (Storage, SQL, Key Vault)
- Azure Firewall with threat intelligence-based filtering
- Defender for Cloud monitors network configuration drift
- No implicit trust between network segments

### 4. Application Access

**Components**: Defender for Cloud Apps, Entra ID App Proxy, Conditional Access

**Implementation**:
- All SaaS apps onboarded to Defender for Cloud Apps for visibility
- Session policies enforce real-time monitoring and DLP controls
- Entra ID Application Proxy publishes on-premises apps without VPN
- OAuth app consent workflow requires admin approval for high-privilege scopes

### 5. Data Protection

**Components**: Microsoft Purview, Defender for Cloud Apps, Defender for Office 365

**Implementation**:
- Sensitivity labels classify data at creation (Confidential, Internal, Public)
- DLP policies prevent sensitive data exfiltration across email, Teams, SharePoint
- Defender for Cloud Apps file policies detect sensitive content in connected SaaS apps
- Encryption enforced for Confidential and above via sensitivity label settings

### 6. Continuous Monitoring

**Components**: Sentinel, Microsoft 365 Defender XDR, Defender for Cloud

**Implementation**:
- All Defender signals aggregate in Sentinel for cross-domain correlation
- Automated investigation and response via XDR fusion alerts
- SOAR playbooks trigger containment actions within minutes
- Continuous compliance monitoring via Defender for Cloud regulatory dashboards

## Architecture Decision Records

### ADR-001: Phishing-Resistant MFA for Privileged Roles
**Decision**: Require FIDO2 security keys or Windows Hello for Business for all accounts with privileged role assignments (Global Admin, Security Admin, Exchange Admin).
**Rationale**: Password + SMS/authenticator MFA is susceptible to adversary-in-the-middle phishing attacks. Phishing-resistant methods eliminate this attack vector for the highest-value targets.

### ADR-002: Block Legacy Authentication
**Decision**: Block all legacy authentication protocols (IMAP, SMTP AUTH, POP3, MAPI) via Conditional Access.
**Rationale**: Legacy protocols do not support modern authentication or MFA. They represent a significant attack surface for credential stuffing and brute force attacks.

### ADR-003: Device Compliance as Access Gate
**Decision**: Require device compliance as a Conditional Access grant control for all corporate app access.
**Rationale**: Identity verification alone is insufficient. A compromised but authenticated device can exfiltrate data or pivot laterally. Device health must be a continuous access signal.

## Maturity Progression

### Phase 1: Foundation (Months 1-3)
- Deploy Entra ID as primary IdP
- Enable MFA for all users
- Block legacy authentication
- Deploy MDE to all endpoints

### Phase 2: Enforcement (Months 4-6)
- Implement risk-based Conditional Access
- Require device compliance for access
- Enable session controls for unmanaged devices
- Deploy sensitivity labels

### Phase 3: Optimization (Months 7-12)
- Continuous access evaluation (CAE)
- Phishing-resistant MFA for all users
- Token protection policies
- Automated access reviews via Identity Governance
