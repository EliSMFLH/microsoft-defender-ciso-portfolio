# Incident Response Playbook: Ransomware

## Overview

| Field | Value |
|---|---|
| **Playbook ID** | IR-PLAY-001 |
| **Threat Type** | Ransomware / Data Encrypted for Impact |
| **MITRE ATT&CK** | T1486, T1490, T1059, T1003, T1021 |
| **Severity** | Critical |
| **SLA** | Detection: 15 min, Containment: 1 hour, Eradication: 24 hours |
| **Owner** | SOC Lead / Incident Commander |

## Detection Sources

- MDE: Ransomware behavior alerts, ASR rule triggers
- Sentinel: Custom KQL analytics rules (see `detection-engineering/endpoint/ransomware-indicators.kql`)
- MDE TVM: Known ransomware vulnerability exploitation
- User reports: Encrypted files, ransom notes

## Severity Classification

| Indicator | Severity | Escalation |
|---|---|---|
| Single device, contained by MDE | High | SOC Tier 2 |
| Multiple devices, active encryption | Critical | Incident Commander + CISO |
| Domain controller compromised | Critical | Executive notification, legal, external IR |
| Data exfiltration confirmed | Critical | Legal, privacy officer, regulatory notification |

---

## Phase 1: Detection and Triage (0-15 minutes)

### Immediate Actions

1. **Validate the alert**
   - Open the incident in Microsoft 365 Defender portal
   - Review the alert timeline and affected entities
   - Confirm ransomware indicators (file encryption, shadow copy deletion, ransom notes)

2. **Assess scope**
   - Run advanced hunting query to identify all affected devices:
     ```kql
     DeviceFileEvents
     | where Timestamp > ago(1h)
     | where ActionType == "FileRenamed"
     | summarize RenameCount = count() by DeviceName
     | where RenameCount > 50
     | sort by RenameCount desc
     ```
   - Check for lateral movement from patient zero
   - Identify the user account associated with the activity

3. **Activate incident response**
   - Assign incident commander
   - Open incident bridge (Teams call or war room)
   - Begin incident log documentation

## Phase 2: Containment (15 min - 1 hour)

### Network Containment

1. **Isolate affected devices via MDE**
   - Use MDE portal: Device page > Response Actions > Isolate Device
   - Select "Full isolation" (allows Defender communication only)
   - For automation: SOAR playbook `auto-isolate-endpoint.json` handles this automatically

2. **Disable compromised accounts**
   - Disable the account in Entra ID
   - Revoke all refresh tokens: `Revoke-AzureADUserAllRefreshToken`
   - If service account: rotate credentials immediately

3. **Block lateral movement**
   - Review and block suspicious IP/domain indicators in MDE custom indicators
   - If Active Directory compromised: isolate domain controllers
   - Disable SMB/RDP between segments if not already restricted

4. **Preserve evidence**
   - Do NOT reboot affected systems
   - Initiate MDE live response session for forensic collection
   - Collect memory dump if possible before isolation
   - Capture network traffic logs from firewall/proxy

## Phase 3: Investigation (1-4 hours)

### Root Cause Analysis

1. **Identify patient zero**
   ```kql
   // Trace the earliest ransomware indicators
   DeviceProcessEvents
   | where Timestamp > ago(7d)
   | where DeviceName in ("affected-device-list")
   | where FileName in~ ("vssadmin.exe", "wmic.exe", "bcdedit.exe")
   | sort by Timestamp asc
   | take 50
   ```

2. **Determine initial access vector**
   - Check email logs for phishing delivery to affected users
   - Review VPN/RDP access logs for compromised credentials
   - Check for exploited vulnerabilities via MDE TVM

3. **Map adversary activity**
   - Build timeline using MDE device timeline
   - Identify persistence mechanisms (scheduled tasks, services, registry)
   - Check for data exfiltration (large outbound transfers, cloud uploads)
   - Determine if Active Directory was compromised (DCSync, Golden Ticket)

4. **Assess data impact**
   - Identify encrypted file shares and their sensitivity classification
   - Determine if data was exfiltrated before encryption (double extortion)
   - Check Defender for Cloud Apps for unusual cloud data access

### Key Investigation Questions

- [ ] How did the attacker gain initial access?
- [ ] How long was the attacker in the environment (dwell time)?
- [ ] Were credentials compromised? Which accounts?
- [ ] Was Active Directory compromised?
- [ ] Was data exfiltrated? What data?
- [ ] Are there persistence mechanisms remaining?
- [ ] Are backup systems intact and uncompromised?

## Phase 4: Eradication (4-24 hours)

1. **Remove persistence mechanisms**
   - Delete malicious scheduled tasks, services, and registry entries
   - Remove unauthorized user accounts or group memberships
   - Clean up malicious files identified during investigation

2. **Reset compromised credentials**
   - Reset passwords for all confirmed compromised accounts
   - Reset the KRBTGT account (twice, 12 hours apart) if AD compromised
   - Rotate all service account passwords
   - Revoke all OAuth tokens for affected users

3. **Patch the entry point**
   - Apply patches for exploited vulnerabilities
   - Strengthen email filtering rules
   - Update firewall rules to block identified C2 infrastructure

4. **Harden environment**
   - Enable ASR rules in block mode if not already active
   - Enforce MFA on all accounts
   - Review and restrict administrative access

## Phase 5: Recovery (24-72 hours)

1. **Validate clean state**
   - Run full MDE scan on all affected and adjacent devices
   - Verify no remaining persistence mechanisms
   - Monitor for re-infection indicators

2. **Restore from backup**
   - Validate backup integrity (ensure backups are not encrypted)
   - Restore from most recent clean backup
   - Prioritize business-critical systems

3. **Gradual reconnection**
   - Release devices from isolation one at a time
   - Monitor closely for 48 hours post-release
   - Validate application functionality

## Phase 6: Post-Incident (72+ hours)

1. **Post-incident review** (use template: `post-incident-review.md`)
2. **Update detection rules** based on findings
3. **Update this playbook** with lessons learned
4. **Executive briefing** for CISO and leadership
5. **Regulatory notifications** if required (breach notification timelines)

## Communication Templates

### Internal Notification (SOC to IT Leadership)
> **SECURITY INCIDENT: Ransomware Activity Detected**
> Active ransomware encryption detected on [X] devices. Containment actions in progress. Incident bridge active at [link]. CISO has been notified. Updates will follow every 30 minutes.

### Executive Briefing Points
- Number of affected devices and users
- Business impact assessment
- Containment status and timeline
- Data exposure assessment
- Regulatory notification requirements
- Recovery timeline estimate

## Decision Tree: To Pay or Not to Pay

> **Organizational position**: Ransom payment is a last resort only after all recovery options are exhausted. Any payment consideration requires CEO and legal counsel approval.

Factors to evaluate:
- Are backups available and clean?
- Is the threat actor known and reliable (decryptor works)?
- What is the business impact of extended downtime?
- Are there regulatory implications of payment (OFAC sanctions)?
- Has law enforcement been consulted?
