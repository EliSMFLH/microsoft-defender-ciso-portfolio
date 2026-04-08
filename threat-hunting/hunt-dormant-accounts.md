# Hunt Playbook: Dormant and Shared Account Abuse

## Hunt Metadata

| Field | Value |
|---|---|
| **Hunt ID** | HUNT-004 |
| **Hypothesis** | Attackers are leveraging dormant accounts (departed employees, unused service accounts) or shared mailboxes as staging points that receive less monitoring scrutiny |
| **MITRE ATT&CK** | T1078 (Valid Accounts), T1078.004 (Cloud Accounts), T1136 (Create Account) |
| **Data Sources** | AADSignInEventsBeta, IdentityLogonEvents, CloudAppEvents |
| **Priority** | Medium |
| **Estimated Duration** | 2-3 hours |

## Hunt Queries

### Query 1: Sign-Ins to Accounts Dormant for 60+ Days
```kql
// Find accounts that were inactive for 60+ days and then suddenly had sign-in activity
let dormancy_period = 60d;
let recent_window = 7d;
let recently_active = AADSignInEventsBeta
    | where Timestamp > ago(recent_window)
    | where ErrorCode == 0
    | distinct AccountUpn;
let previously_dormant = AADSignInEventsBeta
    | where Timestamp between (ago(dormancy_period + recent_window) .. ago(recent_window))
    | where ErrorCode == 0
    | distinct AccountUpn;
recently_active
| join kind=leftanti previously_dormant on AccountUpn
| join kind=inner (
    AADSignInEventsBeta
    | where Timestamp > ago(recent_window)
    | where ErrorCode == 0
    ) on AccountUpn
| project
    Timestamp,
    AccountUpn,
    IPAddress,
    City,
    Country,
    Application,
    DeviceDetail = tostring(DeviceDetail)
| sort by Timestamp desc
```

### Query 2: Shared Mailbox Direct Login
```kql
// Shared mailboxes should be accessed via delegation, not direct login
// Direct logins to shared mailboxes may indicate credential compromise
AADSignInEventsBeta
| where Timestamp > ago(30d)
| where ErrorCode == 0
| where AccountUpn has_any ("shared", "info@", "hr@", "finance@", "support@",
    "admin@", "noreply@", "helpdesk@", "reception@")
// TUNING: Add your shared mailbox naming patterns
| where Application has_any ("Exchange", "Outlook", "Office")
| project
    Timestamp,
    AccountUpn,
    IPAddress,
    City,
    Country,
    Application,
    UserAgent
| sort by Timestamp desc
```

### Query 3: Accounts with No MFA Registered
```kql
// Accounts that can authenticate without MFA are high-value targets
AADSignInEventsBeta
| where Timestamp > ago(7d)
| where ErrorCode == 0
| where isempty(MfaDetail) or MfaDetail == "[]"
| summarize
    SignInCount = count(),
    Applications = make_set(Application, 5),
    IPs = make_set(IPAddress, 10)
    by AccountUpn
| sort by SignInCount desc
```

### Query 4: Service Accounts with Interactive Logons
```kql
// Service accounts should use non-interactive authentication
// Interactive logons suggest credential sharing or compromise
AADSignInEventsBeta
| where Timestamp > ago(30d)
| where ErrorCode == 0
| where AccountUpn has_any ("svc_", "svc-", "service", "api_", "bot_", "automation")
// TUNING: Add your service account naming conventions
| where isnotempty(DeviceDetail)  // Interactive = has device context
| project
    Timestamp,
    AccountUpn,
    IPAddress,
    City,
    Country,
    Application,
    DeviceDetail = tostring(DeviceDetail)
| sort by Timestamp desc
```

### Query 5: Accounts Created and Used Rapidly
```kql
// Accounts created and used within hours may be attacker-created
let new_accounts = CloudAppEvents
    | where Timestamp > ago(30d)
    | where ActionType == "Add user."
    | extend NewUser = tostring(RawEventData.Target[0].ID)
    | project AccountCreated = Timestamp, NewUser, CreatedBy = AccountDisplayName;
let account_usage = AADSignInEventsBeta
    | where Timestamp > ago(30d)
    | where ErrorCode == 0
    | project FirstSignIn = Timestamp, AccountUpn, IPAddress, Application;
new_accounts
| join kind=inner account_usage on $left.NewUser == $right.AccountUpn
| extend HoursToFirstUse = datetime_diff('hour', FirstSignIn, AccountCreated)
| where HoursToFirstUse >= 0 and HoursToFirstUse < 4
| project
    NewUser,
    CreatedBy,
    AccountCreated,
    FirstSignIn,
    HoursToFirstUse,
    IPAddress,
    Application
| sort by HoursToFirstUse asc
```

### Query 6: On-Premises Dormant Account Activity
```kql
// Active Directory accounts that were dormant and recently became active
IdentityLogonEvents
| where Timestamp > ago(7d)
| where ActionType == "LogonSuccess"
| where AccountName !endswith "$"  // Exclude computer accounts
| summarize
    RecentLogons = count(),
    Devices = make_set(DeviceName, 10),
    Protocols = make_set(Protocol, 5)
    by AccountName
| join kind=leftanti (
    IdentityLogonEvents
    | where Timestamp between (ago(90d) .. ago(7d))
    | where ActionType == "LogonSuccess"
    | distinct AccountName
    ) on AccountName
| where RecentLogons > 0
| sort by RecentLogons desc
```

## Analysis Workflow

1. **Dormant accounts**: Query 1 + Query 6 — Cross-reference with HR for departed employees
2. **Shared mailboxes**: Query 2 — Verify all access is via delegation, not direct login
3. **MFA gaps**: Query 3 — These accounts are most vulnerable to credential attacks
4. **Service accounts**: Query 4 — Interactive use suggests credential sharing
5. **New accounts**: Query 5 — Rapid creation-to-use is suspicious
6. **Action**: Disable confirmed dormant accounts, enforce MFA, restrict service account logon types
