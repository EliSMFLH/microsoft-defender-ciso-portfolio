# Post-Incident Review (PIR) Template

## Incident Summary

| Field | Value |
|---|---|
| **Incident ID** | INC-YYYY-NNN |
| **Date of Incident** | YYYY-MM-DD |
| **Date of PIR** | YYYY-MM-DD |
| **Incident Commander** | [Name] |
| **PIR Facilitator** | [Name] |
| **Classification** | True Positive / False Positive / Benign Positive |
| **Determination** | Malware / Phishing / Unauthorized Access / Other |
| **Severity** | Critical / High / Medium / Low |
| **Status** | Resolved |

---

## Timeline

| Time (UTC) | Event | Source |
|---|---|---|
| YYYY-MM-DD HH:MM | Initial compromise / adversary action | [Detection source] |
| YYYY-MM-DD HH:MM | First detection / alert triggered | [MDE / Sentinel / MDO] |
| YYYY-MM-DD HH:MM | SOC triage began | Incident queue |
| YYYY-MM-DD HH:MM | Containment actions initiated | [Isolation / account disable] |
| YYYY-MM-DD HH:MM | Containment confirmed | [Verification method] |
| YYYY-MM-DD HH:MM | Investigation completed | Hunting / forensics |
| YYYY-MM-DD HH:MM | Eradication completed | [Actions taken] |
| YYYY-MM-DD HH:MM | Recovery completed | [Systems restored] |
| YYYY-MM-DD HH:MM | Incident closed | [Final verification] |

## Key Metrics

| Metric | Value | Target | Met? |
|---|---|---|---|
| **Time to Detect (TTD)** | [X hours] | < 1 hour (critical) | Yes/No |
| **Time to Triage (TTT)** | [X minutes] | < 15 minutes | Yes/No |
| **Time to Contain (TTC)** | [X hours] | < 1 hour (critical) | Yes/No |
| **Time to Eradicate (TTE)** | [X hours] | < 24 hours | Yes/No |
| **Time to Recover (TTR)** | [X hours] | < 72 hours | Yes/No |
| **Total Incident Duration** | [X hours] | Varies by severity | - |

---

## Incident Narrative

### What Happened
[Provide a clear, factual description of what occurred. Include the attack chain from initial access through impact.]

### How It Was Detected
[Describe the detection mechanism. Was it automated (Sentinel rule, MDE alert), user-reported, or discovered during hunting?]

### Impact Assessment

| Impact Area | Description |
|---|---|
| **Users affected** | [Number and roles] |
| **Devices affected** | [Number and types] |
| **Data affected** | [Type and sensitivity classification] |
| **Business impact** | [Downtime, financial loss, productivity] |
| **Regulatory impact** | [Breach notification required? Which regulations?] |
| **Reputational impact** | [Customer/partner notification needed?] |

### Root Cause
[Identify the fundamental cause of the incident. Go beyond the proximate cause to the underlying vulnerability or process gap.]

### Attack Chain (MITRE ATT&CK Mapping)

| Tactic | Technique | Details |
|---|---|---|
| Initial Access | [T1566.001 - Phishing] | [How attacker gained entry] |
| Execution | [Technique ID] | [How attacker ran code] |
| Persistence | [Technique ID] | [How attacker maintained access] |
| Privilege Escalation | [Technique ID] | [How attacker elevated privileges] |
| Lateral Movement | [Technique ID] | [How attacker moved through network] |
| Exfiltration | [Technique ID] | [How/if data was stolen] |
| Impact | [Technique ID] | [What damage was done] |

---

## What Worked Well

| Item | Description |
|---|---|
| 1. | [Detection capability that caught the threat] |
| 2. | [Response process that was effective] |
| 3. | [Tool or automation that accelerated response] |
| 4. | [Team coordination that went well] |

## What Needs Improvement

| Item | Description | Owner | Deadline |
|---|---|---|---|
| 1. | [Detection gap identified] | [Team/Person] | [Date] |
| 2. | [Process improvement needed] | [Team/Person] | [Date] |
| 3. | [Tool/automation enhancement] | [Team/Person] | [Date] |
| 4. | [Training need identified] | [Team/Person] | [Date] |

---

## Action Items

### Detection Improvements
- [ ] [New detection rule to create - linked to KQL file]
- [ ] [Existing rule tuning needed]
- [ ] [New data source to onboard]

### Prevention Improvements
- [ ] [Security control to implement or strengthen]
- [ ] [Policy update needed]
- [ ] [Configuration change required]

### Process Improvements
- [ ] [Playbook update needed]
- [ ] [Communication process improvement]
- [ ] [Escalation path change]

### Training
- [ ] [Team training topic]
- [ ] [User awareness topic]

---

## Attendees

| Name | Role | Team |
|---|---|---|
| | Incident Commander | Security Operations |
| | SOC Analyst (primary) | Security Operations |
| | IT Operations | Infrastructure |
| | CISO | Security Leadership |
| | [Other stakeholders] | [Team] |

## Document Control

| Version | Date | Author | Changes |
|---|---|---|---|
| 1.0 | YYYY-MM-DD | [Author] | Initial PIR |
| 1.1 | YYYY-MM-DD | [Author] | Added action items from review |

---

## PIR Meeting Guidelines

1. **Blameless culture**: Focus on systems and processes, not individuals
2. **Facts first**: Base discussion on evidence and timeline, not assumptions
3. **Forward-looking**: Prioritize actionable improvements over rehashing failures
4. **Time-boxed**: PIR meeting should not exceed 60 minutes
5. **Follow-up**: All action items tracked to completion in the next 30 days
