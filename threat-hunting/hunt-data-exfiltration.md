# Hunt Playbook: Data Exfiltration

## Hunt Metadata

| Field | Value |
|---|---|
| **Hunt ID** | HUNT-003 |
| **Hypothesis** | Threat actors or malicious insiders are exfiltrating sensitive data via DNS tunneling, cloud storage uploads, large email attachments, or unauthorized file sharing |
| **MITRE ATT&CK** | T1048 (Exfiltration Over Alternative Protocol), T1567 (Exfiltration Over Web Service), T1041 (Exfiltration Over C2 Channel), T1030 (Data Transfer Size Limits) |
| **Data Sources** | DeviceNetworkEvents, DeviceFileEvents, CloudAppEvents, EmailEvents |
| **Priority** | Medium |
| **Estimated Duration** | 4 hours |

## Hunt Queries

### Query 1: High-Volume DNS Queries (DNS Tunneling Indicator)
```kql
// Detect devices making unusually high volumes of DNS queries to a single domain
// DNS tunneling encodes data in subdomain labels
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where RemotePort == 53
| where ActionType == "ConnectionSuccess"
| extend Domain = tostring(split(RemoteUrl, "/")[0])
| summarize
    QueryCount = count(),
    UniqueDomains = dcount(Domain),
    TopDomains = make_set(Domain, 20)
    by DeviceName, InitiatingProcessFileName, bin(Timestamp, 1h)
| where QueryCount > 1000 and UniqueDomains < 5  // Many queries, few domains
| sort by QueryCount desc
```

### Query 2: Large Outbound Data Transfers
```kql
// Detect unusually large outbound data transfers
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where ActionType == "ConnectionSuccess"
| where RemoteIPType == "Public"
| where RemotePort in (80, 443, 8080, 8443)
| summarize
    TotalBytesSent = sum(SentBytes),
    ConnectionCount = count(),
    UniqueRemoteIPs = dcount(RemoteIP),
    RemoteIPs = make_set(RemoteIP, 10)
    by DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName, bin(Timestamp, 1h)
| where TotalBytesSent > 500000000  // 500 MB in an hour
| extend TotalMBSent = round(TotalBytesSent / 1048576.0, 1)
| sort by TotalBytesSent desc
```

### Query 3: Uploads to Personal Cloud Storage
```kql
// Detect file uploads to consumer cloud storage services
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where RemoteUrl has_any (
    "dropbox.com", "drive.google.com", "onedrive.live.com",
    "mega.nz", "mediafire.com", "wetransfer.com",
    "sendspace.com", "box.com", "icloud.com",
    "anonfiles.com", "file.io", "transfer.sh"
    )
| where ActionType == "ConnectionSuccess"
| summarize
    ConnectionCount = count(),
    TotalBytesSent = sum(SentBytes),
    Services = make_set(RemoteUrl, 10)
    by DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName
| extend TotalMBSent = round(TotalBytesSent / 1048576.0, 1)
| where TotalMBSent > 50  // More than 50 MB uploaded
| sort by TotalMBSent desc
```

### Query 4: Mass File Access Before Departure
```kql
// Detect users accessing unusually high volumes of files (insider threat indicator)
DeviceFileEvents
| where Timestamp > ago(7d)
| where ActionType in ("FileAccessed", "FileRead")
| where FolderPath has_any ("\\Shares\\", "\\DFS\\", "SharePoint", "OneDrive")
| summarize
    FileCount = count(),
    UniqueFolders = dcount(FolderPath),
    FileTypes = make_set(extract(@"\.\w+$", 0, FileName), 10)
    by InitiatingProcessAccountName, DeviceName, bin(Timestamp, 1h)
| where FileCount > 500 and UniqueFolders > 10
| sort by FileCount desc
```

### Query 5: Email Exfiltration (Large Attachment Volume)
```kql
// Detect users sending large volumes of email attachments externally
EmailEvents
| where Timestamp > ago(7d)
| where EmailDirection == "Outbound"
| join kind=inner (
    EmailAttachmentInfo
    | where Timestamp > ago(7d)
    ) on NetworkMessageId
| where RecipientEmailAddress !endswith "contoso.com"  // TUNING: replace with your domain
| summarize
    EmailCount = count(),
    TotalAttachmentSize = sum(FileSize),
    UniqueRecipients = dcount(RecipientEmailAddress),
    Recipients = make_set(RecipientEmailAddress, 10),
    FileTypes = make_set(FileType, 10)
    by SenderFromAddress
| extend TotalMB = round(TotalAttachmentSize / 1048576.0, 1)
| where TotalMB > 100 or EmailCount > 50
| sort by TotalMB desc
```

### Query 6: SharePoint/OneDrive Mass Download
```kql
// Detect bulk file downloads from SharePoint/OneDrive
CloudAppEvents
| where Timestamp > ago(7d)
| where ActionType in ("FileDownloaded", "FileSyncDownloadedFull")
| where Application in ("Microsoft SharePoint Online", "Microsoft OneDrive for Business")
| summarize
    DownloadCount = count(),
    UniqueSites = dcount(ObjectName),
    SampleFiles = make_set(ObjectName, 10)
    by AccountDisplayName, IPAddress, bin(Timestamp, 1h)
| where DownloadCount > 100
| sort by DownloadCount desc
```

### Query 7: USB/Removable Media Data Copy
```kql
// Detect large file copies to removable storage
DeviceFileEvents
| where Timestamp > ago(7d)
| where ActionType in ("FileCreated", "FileModified")
| where FolderPath matches regex @"^[D-Z]:\\" and FolderPath !startswith "C:\\"
// Attempt to identify removable drives (non-C drive)
| summarize
    FileCount = count(),
    TotalSize = sum(FileSize),
    FileTypes = make_set(extract(@"\.\w+$", 0, FileName), 10)
    by DeviceName, InitiatingProcessAccountName, bin(Timestamp, 1h)
| extend TotalMB = round(TotalSize / 1048576.0, 1)
| where FileCount > 50 or TotalMB > 100
| sort by TotalMB desc
```

## Analysis Workflow

1. **Network-level**: Run Queries 1-3 to identify anomalous outbound data flows
2. **File-level**: Run Queries 4, 6, 7 to identify bulk file access and copy activity
3. **Email-level**: Run Query 5 to identify email-based exfiltration
4. **Correlate**: Cross-reference users appearing in multiple queries
5. **Context check**: Verify against HR data (departing employees, contractors ending)
6. **Validate**: Confirm whether file access patterns are consistent with job role

## Insider Threat Indicators to Correlate

- User on performance improvement plan or notice period
- Recent access to sensitive projects outside normal scope
- After-hours activity spikes
- Use of personal email or cloud storage
- Disabling or bypassing DLP controls
