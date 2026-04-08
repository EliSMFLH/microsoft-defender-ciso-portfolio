# Compliance Mapping: Defender Controls to Frameworks

## Purpose

This document maps Microsoft Defender security controls to three major compliance frameworks: NIST CSF 2.0, CIS Controls v8, and ISO 27001:2022. It demonstrates how the Defender ecosystem provides coverage across regulatory requirements.

## NIST Cybersecurity Framework 2.0 Mapping

### GOVERN (GV)

| NIST Function | Subcategory | Defender Control | Product |
|---|---|---|---|
| GV.OC-01 | Organizational context understood | Defender for Cloud regulatory compliance dashboard | Defender for Cloud |
| GV.RM-01 | Risk management process established | TVM exposure score, Secure Score trending | MDE, M365 Defender |
| GV.SC-01 | Supply chain risk management | App governance for OAuth apps, 3rd party app risk | Defender for Cloud Apps |

### IDENTIFY (ID)

| NIST Function | Subcategory | Defender Control | Product |
|---|---|---|---|
| ID.AM-01 | Hardware asset inventory | Device inventory with onboarding status | MDE |
| ID.AM-02 | Software asset inventory | Software inventory with vulnerability context | MDE TVM |
| ID.AM-05 | Asset classification | Sensitivity labels and data classification | Purview + MDA |
| ID.RA-01 | Vulnerability identification | Threat & Vulnerability Management scanning | MDE TVM |
| ID.RA-02 | Threat intelligence | Microsoft Threat Intelligence integration | Sentinel, MDE |
| ID.RA-05 | Risk assessment | Risk-based vulnerability prioritization | MDE TVM |

### PROTECT (PR)

| NIST Function | Subcategory | Defender Control | Product |
|---|---|---|---|
| PR.AA-01 | Identity management | Entra ID as centralized IdP | Entra ID |
| PR.AA-02 | Authentication | MFA via Conditional Access | Entra ID |
| PR.AA-03 | Access control | Risk-based Conditional Access, PIM | Entra ID Protection |
| PR.AA-05 | Least privilege | PIM with JIT activation, access reviews | Entra ID Governance |
| PR.DS-01 | Data-at-rest protection | BitLocker enforcement via compliance policy | Intune + MDE |
| PR.DS-02 | Data-in-transit protection | Sensitivity label encryption | Purview |
| PR.DS-10 | Data-in-use protection | Session controls, DLP policies | MDA, Purview |
| PR.IR-01 | Incident response plan | IR playbooks with SOAR automation | Sentinel |
| PR.PS-01 | Configuration management | Security baselines via Intune | Intune + MDE |
| PR.PS-02 | Software integrity | ASR rules, application control | MDE |

### DETECT (DE)

| NIST Function | Subcategory | Defender Control | Product |
|---|---|---|---|
| DE.CM-01 | Network monitoring | Network protection, web content filtering | MDE |
| DE.CM-02 | Physical environment monitoring | Device risk assessment | MDE |
| DE.CM-03 | Personnel activity monitoring | User and entity behavior analytics | MDI, Sentinel UEBA |
| DE.CM-06 | External service monitoring | Cloud Discovery, connected app monitoring | MDA |
| DE.AE-02 | Event analysis | Advanced hunting, KQL analytics rules | Sentinel, XDR |
| DE.AE-03 | Event correlation | XDR fusion incidents, cross-domain correlation | M365 Defender |
| DE.AE-06 | Alert management | Incident queue with severity and assignment | M365 Defender, Sentinel |

### RESPOND (RS)

| NIST Function | Subcategory | Defender Control | Product |
|---|---|---|---|
| RS.MA-01 | Incident management | Unified incident queue | M365 Defender, Sentinel |
| RS.MA-02 | Incident triage | Auto-investigation and severity classification | M365 Defender AIR |
| RS.AN-03 | Forensic analysis | Advanced hunting, timeline analysis | MDE, Sentinel |
| RS.MI-01 | Incident containment | Device isolation, account disable | MDE, Entra ID |
| RS.MI-02 | Incident eradication | Live response, remediation actions | MDE |

### RECOVER (RC)

| NIST Function | Subcategory | Defender Control | Product |
|---|---|---|---|
| RC.RP-01 | Recovery execution | Release from isolation, account re-enable | MDE, Entra ID |
| RC.CO-01 | Recovery communication | Incident status updates, post-incident reporting | Sentinel workbooks |

---

## CIS Controls v8 Mapping

| CIS Control | Description | Defender Implementation |
|---|---|---|
| **1** | Inventory and Control of Enterprise Assets | MDE device inventory, Intune enrollment |
| **2** | Inventory and Control of Software Assets | MDE TVM software inventory |
| **3** | Data Protection | Purview sensitivity labels, DLP, MDA file policies |
| **4** | Secure Configuration of Enterprise Assets | Intune security baselines, Defender for Cloud recommendations |
| **5** | Account Management | Entra ID, PIM, access reviews |
| **6** | Access Control Management | Conditional Access, risk-based policies |
| **7** | Continuous Vulnerability Management | MDE TVM, Defender for Cloud CSPM |
| **8** | Audit Log Management | Sentinel log collection, retention policies |
| **9** | Email and Web Browser Protections | MDO (Safe Attachments, Safe Links), MDE web protection |
| **10** | Malware Defenses | MDE real-time protection, ASR rules, cloud-delivered protection |
| **11** | Data Recovery | Azure Backup, immutable storage (outside Defender scope) |
| **12** | Network Infrastructure Management | Defender for Cloud network recommendations |
| **13** | Network Monitoring and Defense | MDE network protection, Sentinel network analytics |
| **14** | Security Awareness and Skills Training | MDO attack simulation training |
| **15** | Service Provider Management | MDA app governance, Defender for Cloud third-party connectors |
| **16** | Application Software Security | Defender for DevOps, IaC scanning |
| **17** | Incident Response Management | Sentinel SOAR, M365 Defender incident management |
| **18** | Penetration Testing | MDE TVM breach simulation (complementary) |

---

## ISO 27001:2022 Mapping

| ISO Control | Title | Defender Implementation |
|---|---|---|
| **A.5.1** | Policies for information security | Security baselines, compliance policies |
| **A.5.15** | Access control | Conditional Access, PIM, RBAC |
| **A.5.23** | Information security for cloud services | Defender for Cloud CSPM/CWP |
| **A.5.24** | Incident management planning | Sentinel SOAR playbooks, IR procedures |
| **A.5.25** | Assessment of information security events | XDR incident correlation, triage |
| **A.5.26** | Response to information security incidents | Automated investigation and response |
| **A.5.28** | Collection of evidence | Advanced hunting, forensic timeline |
| **A.6.1** | Screening | Insider risk management (Purview) |
| **A.7.9** | Security of assets off-premises | MDE endpoint protection (on/off network) |
| **A.8.1** | User endpoint devices | MDE, Intune compliance |
| **A.8.3** | Information access restriction | Sensitivity labels, DLP |
| **A.8.5** | Secure authentication | MFA, phishing-resistant authentication |
| **A.8.7** | Protection against malware | MDE antivirus, ASR, cloud protection |
| **A.8.8** | Management of technical vulnerabilities | MDE TVM, Defender for Cloud |
| **A.8.12** | Data leakage prevention | Purview DLP, endpoint DLP, MDA policies |
| **A.8.15** | Logging | Sentinel log collection, unified audit log |
| **A.8.16** | Monitoring activities | Sentinel analytics rules, workbooks |
| **A.8.23** | Web filtering | MDE web content filtering |
| **A.8.25** | Secure development lifecycle | Defender for DevOps |
| **A.8.28** | Secure coding | GitHub Advanced Security integration |

---

## Coverage Gap Analysis

### Well-Covered Areas
- Identity and access management (Entra ID + Conditional Access)
- Endpoint protection and detection (MDE full suite)
- Email security (MDO comprehensive filtering)
- Cloud security posture (Defender for Cloud)
- Logging and monitoring (Sentinel)
- Incident response automation (SOAR)

### Areas Requiring Supplementary Controls
- **Physical security**: Defender does not cover physical access controls
- **Business continuity / disaster recovery**: Azure Backup and Site Recovery required separately
- **Third-party risk assessments**: MDA provides app-level risk but not vendor risk management
- **Privacy management**: Purview provides DLP but dedicated privacy tools may be needed for GDPR/CCPA
- **Security awareness**: MDO attack simulation is good but may need supplementation with a dedicated training platform
