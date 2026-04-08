# Microsoft Defender Ecosystem Overview

## Purpose

This document provides a strategic view of how the Microsoft Defender suite components integrate to form a unified security operations platform. It serves as a reference architecture for enterprise deployment planning and stakeholder communication.

## Ecosystem Components

### Endpoint Protection Layer

**Microsoft Defender for Endpoint (MDE)**
- Endpoint Detection and Response (EDR) with behavioral sensors
- Attack Surface Reduction (ASR) rules for proactive hardening
- Threat & Vulnerability Management (TVM) for risk-based patching prioritization
- Automated Investigation and Remediation (AIR)
- Network protection and web content filtering
- Device control and removable storage policies

### Identity Protection Layer

**Microsoft Defender for Identity (MDI)**
- Active Directory signal monitoring (domain controllers)
- Lateral movement path detection
- Compromised credential detection (Pass-the-Hash, Pass-the-Ticket)
- Reconnaissance activity identification (DNS, SMB, LDAP enumeration)
- Honeytoken account monitoring

**Microsoft Entra ID Protection**
- Risk-based Conditional Access policies
- Sign-in risk detection (impossible travel, anonymous IP, malware-linked IP)
- User risk scoring and automated remediation
- Identity Governance integration for access reviews

### Cloud and SaaS Protection Layer

**Microsoft Defender for Cloud Apps (MDA)**
- Cloud Discovery for shadow IT identification
- OAuth app governance and consent management
- Session controls via Conditional Access App Control (reverse proxy)
- File policy enforcement (DLP integration)
- Connected app API-based monitoring (Box, Salesforce, ServiceNow, etc.)

**Microsoft Defender for Cloud**
- Cloud Security Posture Management (CSPM) across Azure, AWS, GCP
- Cloud Workload Protection (CWP) for VMs, containers, databases, storage
- DevOps security posture with code-to-cloud context
- Regulatory compliance dashboards (PCI DSS, SOC 2, HIPAA)
- Attack path analysis and security graph

### Email and Collaboration Protection Layer

**Microsoft Defender for Office 365 (MDO)**
- Safe Attachments (sandbox detonation)
- Safe Links (URL rewriting and time-of-click protection)
- Anti-phishing policies with impersonation protection
- Zero-hour Auto Purge (ZAP) for retroactive threat removal
- Attack simulation training for user awareness

## Integration Architecture

```
                    ┌─────────────────────────────────┐
                    │   Microsoft 365 Defender (XDR)   │
                    │   Unified Incident Correlation   │
                    └──────────────┬──────────────────┘
                                   │
              ┌────────────────────┼────────────────────┐
              │                    │                     │
    ┌─────────▼──────┐  ┌────────▼────────┐  ┌────────▼────────┐
    │  Defender for   │  │  Defender for   │  │  Defender for   │
    │   Endpoint      │  │   Identity      │  │  Office 365     │
    └─────────┬──────┘  └────────┬────────┘  └────────┬────────┘
              │                  │                     │
              └──────────┬───────┘                     │
                         │                             │
              ┌──────────▼─────────────────────────────▼──┐
              │          Microsoft Sentinel (SIEM)         │
              │    Advanced Hunting  |  Workbooks  |  SOAR │
              └──────────┬────────────────────────────────┘
                         │
              ┌──────────▼──────────┐
              │   Logic Apps /      │
              │   SOAR Playbooks    │
              └─────────────────────┘
```

## Data Connectors

| Source | Connector Type | Data Tables |
|---|---|---|
| Defender for Endpoint | Built-in | DeviceEvents, DeviceProcessEvents, DeviceNetworkEvents, DeviceFileEvents |
| Defender for Identity | Built-in | IdentityLogonEvents, IdentityQueryEvents, IdentityDirectoryEvents |
| Defender for Cloud Apps | Built-in | CloudAppEvents, OAuthConsent |
| Defender for Office 365 | Built-in | EmailEvents, EmailAttachmentInfo, EmailUrlInfo, UrlClickEvents |
| Entra ID | Diagnostic settings | SigninLogs, AuditLogs, RiskyUsers, RiskyServicePrincipals |
| Defender for Cloud | Built-in | SecurityAlert, SecurityRecommendation, SecurityRegulatoryCompliance |
| Azure Activity | Diagnostic settings | AzureActivity |

## Deployment Considerations

### Licensing Requirements
- **Microsoft 365 E5** or **E5 Security add-on** covers MDE, MDI, MDO, MDA
- **Defender for Cloud** requires per-resource enablement (pay-as-you-go)
- **Sentinel** charges per GB ingested (commitment tiers available)
- **Entra ID P2** required for Identity Protection and Conditional Access risk-based policies

### Network Requirements
- MDE sensor requires outbound HTTPS to `*.securitycenter.windows.com`
- MDI sensor on domain controllers requires connectivity to `*.atp.azure.com`
- Sentinel workspace requires Log Analytics workspace in supported Azure region
- Conditional Access App Control requires reverse proxy traffic routing

### Rollout Strategy
1. **Phase 1**: Deploy MDE in audit mode, enable Sentinel data connectors
2. **Phase 2**: Enable ASR rules in block mode, activate MDI sensors
3. **Phase 3**: Configure MDO policies, deploy Conditional Access
4. **Phase 4**: Enable Defender for Cloud across subscriptions, tune SOAR playbooks
