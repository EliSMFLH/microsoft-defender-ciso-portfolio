# Microsoft Defender Deployment Maturity Model

## Purpose

This maturity model provides a phased approach to deploying and operationalizing the Microsoft Defender ecosystem. It follows a Crawl / Walk / Run progression, allowing organizations to build capabilities incrementally while demonstrating measurable security posture improvements.

## Maturity Levels

| Level | Name | Focus | Timeline |
|---|---|---|---|
| **Level 1** | Crawl | Visibility and baseline protection | Months 1-3 |
| **Level 2** | Walk | Active enforcement and detection | Months 4-6 |
| **Level 3** | Run | Automation, optimization, and proactive hunting | Months 7-12 |
| **Level 4** | Lead | Advanced threat intelligence, zero trust maturity | Ongoing |

---

## Level 1: Crawl (Visibility and Baseline Protection)

**Objective**: Establish foundational visibility across endpoints, identity, and email. Deploy sensors and connectors without disrupting operations.

### Endpoint (MDE)
- [ ] Onboard all Windows endpoints to MDE
- [ ] Enable real-time protection (AV) across all devices
- [ ] Deploy ASR rules in **audit mode** (not blocking)
- [ ] Enable Threat & Vulnerability Management scanning
- [ ] Review device inventory for coverage gaps

### Identity (MDI + Entra ID)
- [ ] Deploy MDI sensors on all domain controllers
- [ ] Enable Entra ID sign-in and audit log collection
- [ ] Enable MFA for all users (Conditional Access CA-001)
- [ ] Block legacy authentication (Conditional Access CA-002)
- [ ] Inventory privileged role assignments

### Email (MDO)
- [ ] Enable Safe Attachments in monitor mode
- [ ] Enable Safe Links with URL rewriting
- [ ] Configure anti-phishing policy with impersonation protection
- [ ] Enable ZAP for retroactive threat removal

### Cloud (Defender for Cloud)
- [ ] Enable Defender for Cloud on all Azure subscriptions
- [ ] Enable CSPM tier for posture visibility
- [ ] Review and prioritize security recommendations
- [ ] Connect AWS/GCP accounts (if applicable)

### SIEM (Sentinel)
- [ ] Create Log Analytics workspace
- [ ] Enable Defender data connectors (MDE, MDI, MDO, Entra ID)
- [ ] Import Microsoft-provided analytics rule templates
- [ ] Configure basic alert notification (email to SOC)

### Success Metrics
- 95% endpoint onboarding coverage
- 100% MFA registration
- Sentinel receiving logs from all Defender products
- Initial Secure Score baseline established

---

## Level 2: Walk (Active Enforcement and Detection)

**Objective**: Shift from monitoring to enforcement. Enable blocking controls, build custom detections, and establish SOC processes.

### Endpoint (MDE)
- [ ] Transition ASR rules from audit to **block mode**
- [ ] Enable network protection (block malicious connections)
- [ ] Enable web content filtering (block high-risk categories)
- [ ] Configure automated investigation and remediation (AIR)
- [ ] Onboard macOS and Linux endpoints
- [ ] Enable device control (USB restrictions)

### Identity (MDI + Entra ID)
- [ ] Enable Entra ID Protection risk-based Conditional Access
- [ ] Configure PIM for all privileged roles (JIT activation)
- [ ] Implement Conditional Access: require compliant device (CA-003)
- [ ] Enable MDI honeytoken monitoring
- [ ] Deploy password protection with custom banned passwords

### Email (MDO)
- [ ] Tune Safe Attachments to block mode
- [ ] Launch first attack simulation training campaign
- [ ] Configure user-reported message workflow
- [ ] Implement anti-spam and anti-malware policy tuning

### Cloud Apps (MDA)
- [ ] Enable Cloud Discovery (firewall/proxy log integration)
- [ ] Connect key SaaS apps (Box, Salesforce, ServiceNow)
- [ ] Create file policies for sensitive data detection
- [ ] Configure OAuth app governance (block risky consents)

### Cloud (Defender for Cloud)
- [ ] Enable CWP for servers, SQL, storage, containers
- [ ] Remediate all critical and high recommendations
- [ ] Enable DevOps security connectors
- [ ] Configure regulatory compliance dashboards (NIST, CIS, PCI)

### SIEM (Sentinel)
- [ ] Build custom KQL analytics rules for top threats
- [ ] Deploy first SOAR playbooks (auto-enrichment, notification)
- [ ] Create SOC workbooks for daily operations
- [ ] Establish incident handling procedures and SLAs

### Success Metrics
- ASR rules enforcing on 100% of Windows endpoints
- < 4-hour MTTD for high-severity incidents
- 0 standing privileged access (all via PIM)
- Defender for Cloud compliance score > 70%

---

## Level 3: Run (Automation, Optimization, and Proactive Hunting)

**Objective**: Mature from reactive to proactive security. Implement advanced automation, threat hunting, and continuous improvement.

### Endpoint (MDE)
- [ ] Implement custom detection rules based on hunting findings
- [ ] Enable tamper protection across all endpoints
- [ ] Configure device groups for targeted policy application
- [ ] Run monthly TVM remediation sprints
- [ ] Enable endpoint DLP policies

### Identity
- [ ] Migrate to phishing-resistant MFA for all users (FIDO2/WHfB)
- [ ] Enable Continuous Access Evaluation (CAE)
- [ ] Implement token protection policies
- [ ] Deploy identity governance with automated access reviews
- [ ] Monitor and restrict workload identities (service principals)

### Automation (Sentinel SOAR)
- [ ] Deploy auto-isolation playbook for critical endpoint alerts
- [ ] Deploy auto-disable playbook for compromised accounts
- [ ] Integrate with ticketing system (ServiceNow/Jira)
- [ ] Implement phishing response playbook (full automation)
- [ ] Build executive reporting workbook

### Threat Hunting
- [ ] Establish weekly hunting cadence
- [ ] Create hypothesis-driven hunts mapped to MITRE ATT&CK gaps
- [ ] Use MDE live response for endpoint forensics
- [ ] Convert hunting findings into detection rules
- [ ] Track hunting metrics (hunts conducted, detections created)

### Cloud
- [ ] Implement attack path analysis reviews (weekly)
- [ ] Enable Defender for Cloud DevOps posture management
- [ ] Deploy Azure Policy deny effects for critical guardrails
- [ ] Implement IaC scanning in CI/CD pipelines

### Success Metrics
- < 1-hour MTTD for critical incidents
- < 4-hour MTTR for critical incidents
- 80%+ of incidents with automated initial response
- Defender for Cloud compliance score > 85%
- Secure Score in top quartile for industry

---

## Level 4: Lead (Advanced Maturity)

**Objective**: Operate at industry-leading maturity. Leverage advanced capabilities, contribute to threat intelligence, and achieve near-autonomous security operations.

### Advanced Capabilities
- [ ] Microsoft Security Copilot integration for AI-assisted investigation
- [ ] External attack surface management (EASM)
- [ ] Deception technology (honeytokens at scale)
- [ ] Supply chain risk monitoring via app governance
- [ ] Cross-tenant / multi-tenant security management

### Metrics and Reporting
- [ ] Board-level risk dashboard with trending
- [ ] ROI analysis of Defender investment
- [ ] Benchmarking against industry peers
- [ ] Continuous improvement program with quarterly OKRs

---

## Assessment Template

Use this template to assess current maturity and identify gaps:

| Capability Area | Current Level | Target Level | Gap Items | Owner | Target Date |
|---|---|---|---|---|---|
| Endpoint Protection | | | | | |
| Identity Security | | | | | |
| Email Security | | | | | |
| Cloud Security | | | | | |
| SaaS Security | | | | | |
| SIEM/SOAR | | | | | |
| Threat Hunting | | | | | |
| Automation | | | | | |
| Governance | | | | | |
