# SOC Operations Guide

## Purpose

This guide defines the standard operating procedures for the Security Operations Center (SOC) using Microsoft 365 Defender and Microsoft Sentinel as the primary platforms.

## SOC Structure

### Tiered Model

| Tier | Role | Responsibilities | Tools |
|---|---|---|---|
| **Tier 1** | Alert Analyst | Triage, initial classification, known playbook execution | M365 Defender portal, Sentinel |
| **Tier 2** | Incident Analyst | Deep investigation, threat hunting, custom queries | Advanced Hunting, Live Response |
| **Tier 3** | Senior Analyst / Engineer | Detection engineering, forensics, tool development | KQL, Logic Apps, API |
| **SOC Lead** | Operations Manager | Shift management, escalation, metrics, reporting | Dashboards, workbooks |

### Shift Coverage

| Shift | Hours (UTC) | Staffing |
|---|---|---|
| Day | 08:00 - 16:00 | 2x T1, 1x T2, 1x T3 |
| Evening | 16:00 - 00:00 | 1x T1, 1x T2 |
| Night | 00:00 - 08:00 | 1x T1 (on-call T2/T3) |
| Weekend | 24 hours | 1x T1, on-call T2/T3 |

## Alert Triage Process

### Step 1: Initial Assessment (< 5 minutes)

1. Open the alert/incident in M365 Defender or Sentinel
2. Review alert title, severity, and detection source
3. Check if this is part of an existing incident (auto-correlated by XDR)
4. Assess whether automation (SOAR) has already taken action

### Step 2: Classification Decision

```
                    Alert Received
                         │
                    Is it a known
                    false positive?
                    ┌────┴────┐
                   Yes       No
                    │         │
              Close as    Can you
              False       determine
              Positive    scope in
                          15 min?
                    ┌─────┴─────┐
                   Yes         No
                    │           │
              Classify &   Escalate
              Respond      to Tier 2
              (Tier 1)
```

### Step 3: Investigation Checklist

For every triaged alert, document:
- [ ] **What happened**: Alert description and key indicators
- [ ] **Who is affected**: Users, devices, applications
- [ ] **When**: Timeline of events
- [ ] **Where**: Source IPs, locations, network segments
- [ ] **Scope**: Is this isolated or widespread?
- [ ] **Impact**: Data accessed, systems compromised, business disruption

## Incident Severity and SLAs

| Severity | Definition | Triage SLA | Containment SLA | Update Cadence |
|---|---|---|---|---|
| **Critical** | Active breach, data exfil, ransomware, domain admin compromise | 15 min | 1 hour | Every 30 min |
| **High** | Credential compromise, malware execution, privilege escalation | 30 min | 4 hours | Every 2 hours |
| **Medium** | Suspicious activity, policy violation, recon activity | 2 hours | 24 hours | Daily |
| **Low** | Informational, single anomalous event, misconfiguration | 8 hours | 72 hours | As needed |

## Escalation Matrix

| Condition | Escalate To | Method |
|---|---|---|
| Cannot resolve in 15 min | Tier 2 | Reassign in Sentinel |
| Multiple devices affected | Tier 2 + SOC Lead | Teams alert channel |
| Confirmed compromise | SOC Lead + CISO | Phone + Teams bridge |
| Data breach confirmed | CISO + Legal + Privacy | Emergency bridge |
| Ransomware detected | Incident Commander + CISO + IT Ops | Emergency bridge |

## Common Investigation Workflows

### Suspicious Email Reported

1. Search EmailEvents for the NetworkMessageId
2. Check if Safe Attachments/Links detonated anything
3. Search UrlClickEvents for user clicks
4. If malicious: purge from all mailboxes, block sender/domain
5. If clicked: check user's sign-in logs, force MFA re-auth

### Endpoint Alert (MDE)

1. Open device page in M365 Defender
2. Review alert timeline and process tree
3. Check device risk score and vulnerability status
4. Run Advanced Hunting queries for related activity
5. If malicious: isolate device, collect investigation package
6. If benign: classify as false/benign positive, tune detection

### Identity Alert (Entra ID / MDI)

1. Review sign-in logs for the affected account
2. Check for impossible travel, risky sign-ins, MFA status
3. Review recent Entra ID audit logs for the account
4. Check for inbox rule changes or OAuth app consents
5. If compromised: disable account, revoke sessions, reset MFA

### Cloud Resource Alert (Defender for Cloud)

1. Review the recommendation and affected resource
2. Check the resource's configuration in Azure Portal
3. Assess blast radius (what data/services are exposed)
4. Remediate or escalate to resource owner with SLA

## Handoff Procedures

### Shift Handoff (Every Shift Change)

Each outgoing shift provides:
1. **Active incidents**: Status, next steps, owner
2. **Pending investigations**: What's been done, what remains
3. **Notable events**: Unusual activity that hasn't triggered an alert
4. **Automation status**: Any failed playbooks or connector issues
5. **Staffing notes**: On-call availability, planned absences

**Format**: 10-minute verbal handoff + written summary in SOC Teams channel

### Incident Handoff (Between Tiers)

When escalating an incident:
1. Update incident notes with all investigation findings
2. Include specific queries run and their results
3. State your hypothesis and what remains to be validated
4. Tag the receiving analyst and notify verbally

## Key Portals and Access

| Portal | URL | Purpose |
|---|---|---|
| Microsoft 365 Defender | security.microsoft.com | XDR incidents, hunting, device management |
| Microsoft Sentinel | portal.azure.com (Sentinel blade) | SIEM, analytics rules, workbooks, SOAR |
| Entra ID | entra.microsoft.com | Identity management, Conditional Access, PIM |
| Defender for Cloud | portal.azure.com (Defender blade) | Cloud posture, alerts, recommendations |
| Intune | intune.microsoft.com | Device compliance, configuration profiles |

## SOC Metrics (Tracked Daily)

| Metric | Description | Target |
|---|---|---|
| Alert queue age | Oldest unreviewed alert | < 4 hours (business hours) |
| Triage time (T1) | Time from alert to first action | < 15 min (critical/high) |
| Escalation rate | % of alerts escalated to T2+ | 20-30% (too high = detection tuning needed) |
| False positive rate | % of alerts classified as FP | < 30% (higher = tuning needed) |
| Incidents per shift | Workload balance | Track for staffing decisions |
| SOAR success rate | Automated playbook execution | > 99% |
