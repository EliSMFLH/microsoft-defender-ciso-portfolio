# Microsoft Defender CISO Portfolio

A comprehensive collection of security artifacts demonstrating CISO-level expertise across the Microsoft Defender ecosystem. This repository showcases strategic security governance, custom threat detection, automation, incident response, and security operations capabilities built on the Microsoft security stack.

## Suite Coverage

| Defender Product | Coverage Area |
|---|---|
| **Defender for Endpoint** | EDR, ASR, threat & vulnerability management |
| **Defender for Identity** | Identity threat detection, lateral movement monitoring |
| **Defender for Cloud Apps** | Shadow IT discovery, OAuth app governance, SaaS security |
| **Defender for Office 365** | Email protection, anti-phishing, safe attachments |
| **Defender for Cloud** | CSPM, CWP, multi-cloud posture, DevOps security |
| **Microsoft Sentinel** | SIEM, log aggregation, advanced hunting, SOAR |
| **Microsoft 365 Defender (XDR)** | Cross-domain correlation, automated investigation |
| **Entra ID Protection** | Identity risk, Conditional Access, Zero Trust |

## Repository Structure

### Architecture
Strategic design documents for the Defender ecosystem deployment.
- [Defender Ecosystem Overview](architecture/defender-ecosystem-overview.md) - Full suite architecture and integration map
- [Zero Trust Architecture](architecture/zero-trust-architecture.md) - Zero Trust design using Defender and Entra ID
- [Data Flow Diagrams](architecture/data-flow-diagrams.md) - Log flow from endpoints through Sentinel to SOAR

### Governance
Security governance frameworks, policies, and compliance mappings.
- [Security Policy Framework](governance/security-policy-framework.md) - Organization-wide security policies
- [Risk Assessment Template](governance/risk-assessment-template.md) - Risk register with scoring methodology
- [Compliance Mapping](governance/compliance-mapping.md) - Defender controls mapped to NIST CSF, CIS, and ISO 27001
- [Maturity Model](governance/maturity-model.md) - Defender deployment maturity model (Crawl / Walk / Run)

### Detection Engineering
Custom KQL detection queries aligned to MITRE ATT&CK across 7 threat categories.
- [Detection Philosophy & MITRE Coverage](detection-engineering/README.md) - Detection strategy and ATT&CK alignment
- **Endpoint**: [Credential Dumping](detection-engineering/endpoint/credential-dumping.kql) | [Ransomware](detection-engineering/endpoint/ransomware-indicators.kql) | [Lateral Movement](detection-engineering/endpoint/lateral-movement.kql)
- **Identity**: [Brute Force / Password Spray](detection-engineering/identity/brute-force-detection.kql) | [Privilege Escalation](detection-engineering/identity/privilege-escalation.kql)
- **Cloud Apps**: [Impossible Travel](detection-engineering/cloud-apps/impossible-travel.kql) | [OAuth App Abuse](detection-engineering/cloud-apps/oauth-app-abuse.kql)
- **Email**: [Phishing Detection](detection-engineering/email/phishing-detection.kql) | [Business Email Compromise](detection-engineering/email/bec-detection.kql)
- **Persistence**: [Scheduled Tasks & Registry Persistence](detection-engineering/persistence/scheduled-task-persistence.kql)
- **Defense Evasion**: [Defender Tampering, AMSI Bypass, Log Clearing](detection-engineering/defense-evasion/defense-evasion-techniques.kql)
- **Exfiltration**: [Data Exfiltration Indicators](detection-engineering/exfiltration/data-exfiltration-detection.kql)

### Threat Hunting
Hypothesis-driven threat hunting program with structured playbooks.
- [Hunting Program Overview](threat-hunting/README.md) - Program strategy, hypothesis library, metrics
- [LOLBins Hunt](threat-hunting/hunt-lolbins.md) - Living-off-the-land binary abuse detection
- [Service Principal Abuse](threat-hunting/hunt-service-principal-abuse.md) - Cloud identity persistence
- [Data Exfiltration Hunt](threat-hunting/hunt-data-exfiltration.md) - DNS tunneling, cloud uploads, insider threat
- [Dormant Account Abuse](threat-hunting/hunt-dormant-accounts.md) - Stale and shared account compromise

### Cloud Security
Multi-cloud security posture management and container security.
- [Azure Security Baseline](cloud-security/azure/azure-security-baseline.md) - Azure Policy, Defender for Cloud configuration
- [Multi-Cloud Posture Management](cloud-security/multi-cloud/multi-cloud-posture-management.md) - Azure + AWS + GCP unified security
- [Container Security Strategy](cloud-security/containers/container-security-strategy.md) - Build-to-runtime AKS/EKS/GKE security

### Automation
PowerShell scripts and SOAR playbooks for security operations.
- [Automation Strategy](automation/README.md) - Automation philosophy and tooling
- **PowerShell**:
  - [Defender Health Check](automation/powershell/defender-health-check.ps1) - Endpoint coverage and sensor health audit
  - [Incident Export](automation/powershell/incident-export.ps1) - Export incidents to CSV for reporting
  - [Stale Account Audit](automation/powershell/stale-account-audit.ps1) - Dormant accounts, MFA gaps, over-privileged roles
  - [Secure Score Reporter](automation/powershell/secure-score-reporter.ps1) - Score trends and improvement actions
- **SOAR Playbooks (Logic Apps)**:
  - [Auto-Isolate Endpoint](automation/soar-playbooks/auto-isolate-endpoint.json) - Critical alert auto-containment
  - [Phishing Response](automation/soar-playbooks/phishing-response.json) - End-to-end phishing remediation

### SOC Operations
Standard operating procedures and analyst guidance.
- [SOC Operations Guide](soc-operations/soc-operations-guide.md) - Tiered model, triage process, escalation matrix, SLAs
- [Alert Tuning Process](soc-operations/alert-tuning-process.md) - False positive reduction methodology

### Incident Response
Playbooks and templates for structured incident handling.
- [Ransomware IR Playbook](incident-response/ir-playbook-ransomware.md) - Full lifecycle ransomware response
- [Business Email Compromise IR Playbook](incident-response/ir-playbook-bec.md) - BEC detection through recovery
- [Post-Incident Review Template](incident-response/post-incident-review.md) - Blameless PIR framework

### Security Awareness
Human firewall development using MDO Attack Simulation Training.
- [Security Awareness Program](security-awareness/security-awareness-program.md) - Simulation calendar, training framework, metrics

### Supply Chain Security
Third-party and vendor risk management.
- [Third-Party Risk Management](supply-chain-security/third-party-risk-management.md) - SaaS governance, OAuth controls, vendor assessment

### Executive Dashboards & Reporting
KPI definitions, posture reporting, and executive communication templates.
- [Executive KPIs](dashboards/executive-kpis.md) - CISO-level metrics and Sentinel workbook queries
- [Security Posture Scorecard](dashboards/security-posture-scorecard.md) - Secure Score tracking and improvement planning
- [CISO Monthly Report Template](reporting-templates/ciso-monthly-report.md) - Structured monthly reporting
- [Board Security Briefing Template](reporting-templates/board-security-briefing.md) - Quarterly board-level communication

## Frameworks Referenced

- **NIST Cybersecurity Framework (CSF) 2.0**
- **CIS Controls v8**
- **ISO/IEC 27001:2022**
- **MITRE ATT&CK for Enterprise**
- **Microsoft Zero Trust Maturity Model**
- **OWASP Top 10**

## About

This repository represents security program artifacts developed through hands-on experience deploying and managing Microsoft Defender across enterprise environments. All content is template-based and contains no sensitive organizational data.

**Key highlights**:
- 11 KQL detection query files covering 20+ MITRE ATT&CK techniques
- 4 structured threat hunting playbooks with executable queries
- 4 PowerShell automation scripts for operational efficiency
- 2 SOAR playbooks (Azure Logic Apps) for automated incident response
- Comprehensive governance framework mapped to 3 compliance standards
- Multi-cloud security coverage (Azure, AWS, GCP)
- Executive reporting templates for board and C-suite communication

## License

[MIT License](LICENSE)
