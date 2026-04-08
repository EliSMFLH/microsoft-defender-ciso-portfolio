# Hunt Playbook: Service Principal and App Registration Abuse

## Hunt Metadata

| Field | Value |
|---|---|
| **Hunt ID** | HUNT-002 |
| **Hypothesis** | Attackers have compromised or created service principals to maintain persistent, stealthy access to cloud resources without triggering user-based alerts |
| **MITRE ATT&CK** | T1098.003 (Additional Cloud Credentials), T1078.004 (Cloud Accounts), T1136.003 (Cloud Account) |
| **Data Sources** | CloudAppEvents, AADSignInEventsBeta, AuditLogs |
| **Priority** | High |
| **Estimated Duration** | 3 hours |

## Background

Service principals and app registrations in Entra ID are often overlooked in security monitoring. Attackers who gain sufficient privileges can create new app registrations, add credentials (secrets or certificates) to existing ones, or grant high-privilege API permissions. These non-interactive identities bypass MFA, Conditional Access (in many configurations), and user behavior analytics.

## Hunt Queries

### Query 1: Recently Created App Registrations
```kql
// Identify all app registrations created in the past 30 days
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType == "Add application."
| extend
    AppName = tostring(RawEventData.Target[0].ID),
    CreatedBy = AccountDisplayName,
    CreatedByUPN = AccountObjectId
| project
    Timestamp,
    AppName,
    CreatedBy,
    CreatedByUPN,
    IPAddress
| sort by Timestamp desc
```

### Query 2: Credentials Added to Existing Apps
```kql
// New secrets or certificates added to existing service principals
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType in (
    "Add service principal credentials.",
    "Update application - Certificates and secrets management"
    )
| extend
    TargetApp = tostring(RawEventData.Target[0].ID),
    ModifiedBy = AccountDisplayName,
    ModifiedByUPN = AccountObjectId
| project
    Timestamp,
    ActionType,
    TargetApp,
    ModifiedBy,
    ModifiedByUPN,
    IPAddress
| sort by Timestamp desc
```

### Query 3: High-Privilege API Permissions Granted
```kql
// App permissions (application-level, not delegated) granted to service principals
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType == "Add app role assignment to service principal."
| extend
    TargetApp = tostring(RawEventData.Target[0].ID),
    Permission = tostring(RawEventData.Target[2].ID),
    GrantedBy = AccountDisplayName
| where Permission has_any (
    "Mail.ReadWrite", "Mail.Send", "Mail.Read",
    "Files.ReadWrite.All", "Sites.ReadWrite.All",
    "Directory.ReadWrite.All", "RoleManagement.ReadWrite.Directory",
    "Application.ReadWrite.All", "AppRoleAssignment.ReadWrite.All",
    "User.ReadWrite.All", "Group.ReadWrite.All"
    )
| project
    Timestamp,
    TargetApp,
    Permission,
    GrantedBy,
    IPAddress
| sort by Timestamp desc
```

### Query 4: Service Principal Sign-Ins from Unusual IPs
```kql
// Non-interactive sign-ins by service principals from unexpected locations
AADSignInEventsBeta
| where Timestamp > ago(30d)
| where Application != ""
| where ErrorCode == 0
| where isnotempty(IPAddress)
| summarize
    SignInCount = count(),
    UniqueIPs = dcount(IPAddress),
    IPs = make_set(IPAddress, 20),
    Countries = make_set(Country, 10)
    by Application, AccountObjectId
| where UniqueIPs > 3  // SPs typically sign in from 1-2 IPs
| sort by UniqueIPs desc
```

### Query 5: App Registrations with No Owner
```kql
// Orphaned apps (owner left org) are high-risk takeover targets
CloudAppEvents
| where Timestamp > ago(90d)
| where ActionType == "Remove owner from application."
| extend
    AppName = tostring(RawEventData.Target[0].ID),
    RemovedOwner = tostring(RawEventData.Target[1].ID)
| project
    Timestamp,
    AppName,
    RemovedOwner,
    ActionPerformedBy = AccountDisplayName
| sort by Timestamp desc
```

### Query 6: Service Principals Accessing Mail or Files
```kql
// Detect service principals that are reading mail or accessing SharePoint/OneDrive
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType in ("MailItemsAccessed", "FileAccessed", "FileDownloaded", "FileSyncDownloadedFull")
| where AccountType == "Application"  // Non-interactive / service principal
| summarize
    AccessCount = count(),
    ResourceTypes = make_set(ActionType, 5),
    FirstAccess = min(Timestamp),
    LastAccess = max(Timestamp)
    by Application, AccountObjectId
| where AccessCount > 100
| sort by AccessCount desc
```

### Query 7: Multi-Tenant Apps Consented Recently
```kql
// Multi-tenant apps from external publishers that were recently consented
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType == "Consent to application."
| extend
    AppName = tostring(RawEventData.Target[0].ID),
    ConsentedBy = AccountDisplayName,
    ConsentType = iff(RawEventData has "AllPrincipals", "Admin (Org-Wide)", "User")
| project
    Timestamp,
    AppName,
    ConsentedBy,
    ConsentType,
    IPAddress
| sort by Timestamp desc
```

## Analysis Workflow

1. **Inventory audit**: Query 1 — Review all recently created apps. Flag any created by non-admin users or from unusual IPs.
2. **Credential audit**: Query 2 — Check for secrets/certs added to sensitive apps (especially Microsoft first-party or high-privilege custom apps).
3. **Permission audit**: Query 3 — Flag any application permissions that provide broad access (Mail, Files, Directory).
4. **Behavioral analysis**: Query 4 — SPs signing in from multiple IPs or unexpected countries indicate compromise.
5. **Orphan cleanup**: Query 5 — Identify apps with no owner and assess whether they are still needed.
6. **Data access review**: Query 6 — SPs accessing mail or files in bulk may indicate data exfiltration.
7. **Third-party review**: Query 7 — Validate all recently consented multi-tenant apps.

## Pivot Questions

For any suspicious finding:
- Who created or modified this app registration?
- What business purpose does it serve?
- Is the owner still with the organization?
- When were credentials last rotated?
- What resources has this SP accessed in the past 30 days?
- Is this SP excluded from any Conditional Access policies?

## Expected Outcomes

- Identify unauthorized or orphaned app registrations
- Discover over-privileged service principals
- Find credential additions that weren't change-managed
- Detect service principals being used for data exfiltration
- Create workload identity Conditional Access policies for high-risk SPs
