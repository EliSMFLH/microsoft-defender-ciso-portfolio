# Detection Engineering

## Detection Philosophy

This detection library follows a threat-informed approach, aligning custom detections to the MITRE ATT&CK framework. Each query is designed to run in Microsoft 365 Defender Advanced Hunting or Microsoft Sentinel, using KQL (Kusto Query Language).

## Design Principles

1. **Threat-Informed**: Every detection maps to a specific ATT&CK technique
2. **Low False Positive**: Queries include tuning guidance and exclusion patterns
3. **Actionable**: Alerts include enough context for immediate triage
4. **Layered**: Multiple detections per technique for defense in depth
5. **Documented**: Each query includes logic explanation and response guidance

## MITRE ATT&CK Coverage Map

| Tactic | Technique | Detection | Location |
|---|---|---|---|
| **Credential Access** | T1003 - OS Credential Dumping | LSASS access, Mimikatz indicators | [endpoint/credential-dumping.kql](endpoint/credential-dumping.kql) |
| **Impact** | T1486 - Data Encrypted for Impact | Ransomware file encryption patterns | [endpoint/ransomware-indicators.kql](endpoint/ransomware-indicators.kql) |
| **Lateral Movement** | T1021 - Remote Services | RDP, SMB, WinRM lateral movement | [endpoint/lateral-movement.kql](endpoint/lateral-movement.kql) |
| **Credential Access** | T1110.003 - Password Spraying | Distributed auth failures | [identity/brute-force-detection.kql](identity/brute-force-detection.kql) |
| **Privilege Escalation** | T1078.004 - Cloud Accounts | Suspicious role assignments | [identity/privilege-escalation.kql](identity/privilege-escalation.kql) |
| **Initial Access** | T1078 - Valid Accounts | Impossible travel login | [cloud-apps/impossible-travel.kql](cloud-apps/impossible-travel.kql) |
| **Persistence** | T1098.003 - Additional Cloud Credentials | Malicious OAuth consent | [cloud-apps/oauth-app-abuse.kql](cloud-apps/oauth-app-abuse.kql) |
| **Initial Access** | T1566 - Phishing | Advanced phishing indicators | [email/phishing-detection.kql](email/phishing-detection.kql) |
| **Initial Access** | T1534 - Internal Spearphishing | BEC patterns | [email/bec-detection.kql](email/bec-detection.kql) |
| **Persistence** | T1053.005 - Scheduled Task | Suspicious scheduled tasks, registry run keys, WMI | [persistence/scheduled-task-persistence.kql](persistence/scheduled-task-persistence.kql) |
| **Defense Evasion** | T1562 - Impair Defenses | Defender tampering, log clearing, AMSI bypass | [defense-evasion/defense-evasion-techniques.kql](defense-evasion/defense-evasion-techniques.kql) |
| **Exfiltration** | T1567 - Exfil Over Web Service | Cloud storage uploads, email exfil, USB copy | [exfiltration/data-exfiltration-detection.kql](exfiltration/data-exfiltration-detection.kql) |

## Query Execution

### Microsoft 365 Defender Advanced Hunting
1. Navigate to security.microsoft.com > Hunting > Advanced Hunting
2. Paste the KQL query into the editor
3. Click "Run query" to validate results
4. Click "Create detection rule" to operationalize

### Microsoft Sentinel Analytics Rules
1. Navigate to Sentinel > Analytics > Create > Scheduled query rule
2. Paste the KQL query into the rule logic
3. Configure entity mapping based on the comments in each query
4. Set the query frequency and lookback period as noted in each file

## Tuning Guidance

Each query file contains:
- `// TUNING:` comments for environment-specific adjustments
- Common exclusion patterns (service accounts, admin tools, etc.)
- Recommended alert threshold and frequency
- Entity mapping suggestions for Sentinel

## Contributing New Detections

When adding detections:
1. Map to a specific MITRE ATT&CK technique
2. Test with at least 30 days of historical data
3. Document false positive scenarios and exclusions
4. Include response actions in comments
5. Update this README with the new coverage entry
