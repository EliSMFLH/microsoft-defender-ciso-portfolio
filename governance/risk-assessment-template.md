# Risk Assessment Template

## Purpose

This template provides a structured approach to identifying, scoring, and tracking security risks across the enterprise. It integrates with Microsoft Defender telemetry to provide data-driven risk quantification.

## Risk Scoring Methodology

### Likelihood Scale

| Score | Level | Description | Defender Signal |
|---|---|---|---|
| 1 | Rare | Unlikely to occur in the next 12 months | No related alerts in past 12 months |
| 2 | Unlikely | May occur once in 12 months | 1-2 low-severity alerts observed |
| 3 | Possible | May occur several times in 12 months | Monthly low/medium alerts observed |
| 4 | Likely | Expected to occur monthly or more | Weekly medium/high alerts observed |
| 5 | Almost Certain | Expected to occur weekly or is ongoing | Active exploitation or daily alerts |

### Impact Scale

| Score | Level | Financial | Operational | Reputational |
|---|---|---|---|---|
| 1 | Negligible | < $10K | < 1 hour downtime | No external visibility |
| 2 | Minor | $10K - $100K | 1-8 hours downtime | Limited internal awareness |
| 3 | Moderate | $100K - $1M | 1-3 days downtime | Industry press coverage |
| 4 | Major | $1M - $10M | 3-14 days downtime | National press coverage |
| 5 | Severe | > $10M | > 14 days downtime | Regulatory action, customer loss |

### Risk Score Matrix

```
Impact ▲
   5   │  5   10   15   20   25
   4   │  4    8   12   16   20
   3   │  3    6    9   12   15
   2   │  2    4    6    8   10
   1   │  1    2    3    4    5
       └──────────────────────── ▶ Likelihood
          1    2    3    4    5
```

| Risk Score | Rating | Response Required |
|---|---|---|
| 1-4 | **Low** | Accept with monitoring |
| 5-9 | **Medium** | Mitigate within 90 days |
| 10-15 | **High** | Mitigate within 30 days, CISO review |
| 16-25 | **Critical** | Immediate action, executive notification |

---

## Risk Register Template

### Risk Entry Format

| Field | Description |
|---|---|
| **Risk ID** | Unique identifier (RISK-YYYY-NNN) |
| **Title** | Short description of the risk |
| **Category** | Endpoint, Identity, Cloud, Email, Data, Network, Third Party |
| **Description** | Detailed risk narrative |
| **Threat Actor** | External, Insider, Supply Chain, Nation State |
| **MITRE ATT&CK** | Relevant technique IDs |
| **Likelihood** | 1-5 with justification |
| **Impact** | 1-5 with justification |
| **Inherent Risk** | Likelihood x Impact (before controls) |
| **Current Controls** | Existing mitigations and their Defender components |
| **Control Effectiveness** | Strong / Adequate / Weak |
| **Residual Risk** | Risk score after controls |
| **Risk Owner** | Accountable individual |
| **Treatment Plan** | Accept / Mitigate / Transfer / Avoid |
| **Target Date** | Remediation deadline |
| **Status** | Open / In Progress / Closed |

---

## Sample Risk Register Entries

### RISK-2026-001: Ransomware via Phishing

| Field | Value |
|---|---|
| **Title** | Ransomware deployment via phishing email with macro-enabled attachment |
| **Category** | Email, Endpoint |
| **MITRE ATT&CK** | T1566.001, T1204.002, T1059.001, T1486 |
| **Likelihood** | 4 (weekly phishing attempts observed in MDO) |
| **Impact** | 5 (potential for organization-wide encryption) |
| **Inherent Risk** | 20 (Critical) |
| **Current Controls** | MDO Safe Attachments (detonation), ASR rules blocking macros, MDE EDR with automated remediation, Sentinel analytics rules for ransomware indicators |
| **Control Effectiveness** | Strong |
| **Residual Risk** | 8 (Medium) |
| **Risk Owner** | CISO |
| **Treatment Plan** | Mitigate - Continue current controls, add attack simulation training |

### RISK-2026-002: Credential Compromise via Password Spray

| Field | Value |
|---|---|
| **Title** | Account compromise through automated password spray against Entra ID |
| **Category** | Identity |
| **MITRE ATT&CK** | T1110.003, T1078.004 |
| **Likelihood** | 5 (daily password spray attempts in sign-in logs) |
| **Impact** | 4 (potential for data exfiltration and lateral movement) |
| **Inherent Risk** | 20 (Critical) |
| **Current Controls** | MFA enforced for all users, Entra ID Smart Lockout, Conditional Access blocking risky sign-ins, MDI monitoring for spray patterns |
| **Control Effectiveness** | Strong |
| **Residual Risk** | 6 (Medium) |
| **Risk Owner** | Identity Team Lead |
| **Treatment Plan** | Mitigate - Migrate to phishing-resistant MFA, implement Entra ID Password Protection with custom banned passwords |

### RISK-2026-003: Cloud Misconfiguration

| Field | Value |
|---|---|
| **Title** | Data exposure due to cloud resource misconfiguration (open storage, permissive NSGs) |
| **Category** | Cloud |
| **MITRE ATT&CK** | T1530, T1190 |
| **Likelihood** | 3 (Defender for Cloud reports 12 high-severity misconfigurations) |
| **Impact** | 4 (regulated data exposure, potential breach notification) |
| **Inherent Risk** | 12 (High) |
| **Current Controls** | Defender for Cloud CSPM, Azure Policy for guardrails, monthly posture review |
| **Control Effectiveness** | Adequate |
| **Residual Risk** | 8 (Medium) |
| **Risk Owner** | Cloud Platform Team Lead |
| **Treatment Plan** | Mitigate - Remediate all critical/high findings within 30 days, implement Azure Policy deny effects for storage public access |

---

## Risk Review Cadence

| Activity | Frequency | Participants | Output |
|---|---|---|---|
| Risk register update | Monthly | Security team | Updated register |
| Control effectiveness review | Quarterly | Security + IT Ops | Control gap report |
| Executive risk briefing | Quarterly | CISO + Executive team | Risk summary dashboard |
| Full risk assessment | Annually | Cross-functional | Annual risk report |
| Ad hoc assessment | As needed | Security team | Event-triggered assessment |

## Defender-Driven Risk Metrics

These metrics are sourced directly from Defender telemetry to support data-driven risk quantification:

- **MDE Exposure Score**: Aggregate endpoint vulnerability exposure (0-100)
- **Secure Score**: Microsoft 365 security posture percentage
- **CSPM Compliance %**: Defender for Cloud recommendation compliance rate
- **Mean Time to Detect (MTTD)**: Average time from compromise to detection
- **Mean Time to Respond (MTTR)**: Average time from detection to containment
- **Phishing Simulation Fail Rate**: Percentage of users who fail simulated phishing
