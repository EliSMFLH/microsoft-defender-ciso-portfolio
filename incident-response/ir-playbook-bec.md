# Incident Response Playbook: Business Email Compromise (BEC)

## Overview

| Field | Value |
|---|---|
| **Playbook ID** | IR-PLAY-002 |
| **Threat Type** | Business Email Compromise / Account Takeover |
| **MITRE ATT&CK** | T1534, T1114, T1098, T1078, T1566.001 |
| **Severity** | High-Critical |
| **SLA** | Detection: 30 min, Containment: 2 hours, Investigation: 24 hours |
| **Owner** | SOC Lead |

## Detection Sources

- Sentinel: Custom BEC detection rules (see `detection-engineering/email/bec-detection.kql`)
- Entra ID Protection: Impossible travel, unfamiliar sign-in properties
- MDO: User-reported phishing messages
- Defender for Cloud Apps: Suspicious inbox rule creation, mass mail access
- Finance/executive reports: Unusual wire transfer requests

---

## Phase 1: Detection and Triage (0-30 minutes)

### Validate the Compromise

1. **Review the triggering alert**
   - Identify the affected user account
   - Determine the alert type (inbox rule, impossible travel, user report)

2. **Check for compromise indicators**
   ```kql
   // Recent sign-in activity for the suspected account
   AADSignInEventsBeta
   | where Timestamp > ago(7d)
   | where AccountUpn =~ "affected.user@contoso.com"
   | project Timestamp, IPAddress, City, Country, Application, ErrorCode, RiskState
   | sort by Timestamp desc
   ```

3. **Check for inbox rule manipulation**
   ```kql
   CloudAppEvents
   | where Timestamp > ago(7d)
   | where AccountDisplayName =~ "Affected User"
   | where ActionType in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox")
   | project Timestamp, ActionType, RawEventData, IPAddress
   ```

4. **Classify the incident**
   - **Account Takeover Only**: Attacker has access but no financial fraud attempted
   - **Active BEC**: Attacker impersonating user to request wire transfers or data
   - **Data Exfiltration**: Mailbox data being forwarded or downloaded

## Phase 2: Containment (30 min - 2 hours)

### Immediate Actions

1. **Disable the compromised account**
   - Block sign-in in Entra ID (do NOT delete the account)
   - Revoke all refresh tokens
   - Revoke all OAuth app consents granted during compromise window

2. **Remove malicious inbox rules**
   - Remove any forwarding rules, redirect rules, or delete rules
   - Check for mailbox delegation changes
   - Remove any mailbox forwarding (SMTP forwarding)

3. **Block attacker access**
   - Add attacker IP addresses to Conditional Access named locations (blocked)
   - Add attacker IP to MDE custom indicator (block)
   - Block any malicious OAuth apps in Entra ID Enterprise Applications

4. **Notify impacted parties**
   - If wire transfer requests were sent: immediately notify recipients
   - Contact finance team to hold any pending transfers
   - If vendor/partner impersonation: notify the vendor

## Phase 3: Investigation (2-24 hours)

### Determine Scope of Compromise

1. **Identify initial access method**
   - Phishing email with credential harvesting link
   - Adversary-in-the-middle (AiTM) token theft
   - Password spray / brute force success
   - OAuth consent phishing

2. **Timeline the attacker's actions**
   ```kql
   // All actions by the compromised account
   CloudAppEvents
   | where Timestamp > ago(30d)
   | where AccountDisplayName =~ "Affected User"
   | where IPAddress in ("attacker-ip-1", "attacker-ip-2")
   | project Timestamp, ActionType, Application, IPAddress
   | sort by Timestamp asc
   ```

3. **Check for data access**
   - Emails read or forwarded to external addresses
   - SharePoint/OneDrive files accessed or downloaded
   - Teams messages or channels accessed
   - Contact list or GAL exported

4. **Check for secondary targets**
   - Internal phishing emails sent from the compromised account
   - Other users who received and may have clicked malicious links
   - Vendor/partner accounts that may have been targeted

5. **Assess financial impact**
   - Review outbound emails for wire transfer or payment change requests
   - Check if any fraudulent transactions were initiated
   - Identify recipients of fraudulent requests

### Key Investigation Questions

- [ ] How was the account compromised (phishing, AiTM, password spray)?
- [ ] When did the compromise begin (first attacker sign-in)?
- [ ] What inbox rules were created? What emails were forwarded?
- [ ] Were any emails sent impersonating the victim?
- [ ] Was any financial fraud attempted or completed?
- [ ] Were other accounts targeted from this compromise?
- [ ] Was any sensitive data accessed or exfiltrated?
- [ ] Were any OAuth apps consented to?

## Phase 4: Eradication and Recovery

1. **Reset credentials**
   - Reset user password
   - Re-register MFA (attacker may have added their own MFA method)
   - Review and remove any unrecognized authentication methods

2. **Clean up persistence**
   - Remove all attacker-created inbox rules
   - Remove mailbox forwarding
   - Remove unauthorized OAuth app consents
   - Remove attacker-added MFA methods or FIDO keys

3. **Restore account access**
   - Re-enable sign-in after cleanup
   - Require password change on next login
   - Monitor sign-in logs closely for 30 days

4. **Recall malicious emails**
   - Use MDO to soft-delete any phishing emails sent from the compromised account
   - Notify internal recipients that emails from the account during the compromise window should not be trusted

## Phase 5: Post-Incident

1. **Post-incident review** (see `post-incident-review.md`)
2. **User security training** for the affected user
3. **Control improvements**
   - Evaluate phishing-resistant MFA deployment
   - Review Conditional Access policies
   - Consider Conditional Access App Control for session monitoring
4. **Update detection rules** based on attacker TTPs
5. **Financial recovery** - work with finance and bank to reverse fraudulent transfers

## BEC Financial Fraud Response

### If Fraudulent Wire Transfer Was Sent

**Time is critical** - the first 24-72 hours determine recovery likelihood.

1. **Immediately** contact the sending bank to request a wire recall
2. Contact FBI IC3 (ic3.gov) to file a complaint and request BEC recovery
3. Contact the receiving bank to request a hold on funds
4. Preserve all email evidence (do not delete anything)
5. Document the chain of events for law enforcement

### Red Flags for BEC Emails
- Urgency language ("must be completed today", "time-sensitive")
- Request to change payment details or bank accounts
- Request to bypass normal approval processes
- Unusual sender behavior (different writing style, unusual requests)
- Reply-to address different from display name
