# Hunt Playbook: Living-Off-the-Land Binaries (LOLBins)

## Hunt Metadata

| Field | Value |
|---|---|
| **Hunt ID** | HUNT-001 |
| **Hypothesis** | Attackers are using legitimate Windows binaries (LOLBins) to execute malicious payloads, download tools, and evade signature-based detection |
| **MITRE ATT&CK** | T1218 (System Binary Proxy Execution), T1059 (Command and Scripting Interpreter), T1197 (BITS Jobs), T1036 (Masquerading) |
| **Data Sources** | DeviceProcessEvents, DeviceNetworkEvents, DeviceFileEvents |
| **Priority** | High |
| **Estimated Duration** | 3-4 hours |

## Background

Living-off-the-land binaries (LOLBins) are legitimate, signed Windows executables that can be abused for malicious purposes. Because they are trusted system tools, they often bypass application whitelisting and generate fewer alerts than custom malware. Common LOLBins include certutil, mshta, regsvr32, rundll32, msiexec, and BITS.

## Hunt Queries

### Query 1: Certutil Used for File Download
```kql
// Certutil downloading files from the internet (common for payload staging)
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName =~ "certutil.exe"
| where ProcessCommandLine has_any ("-urlcache", "-verifyctl", "-split", "http://", "https://")
| where ProcessCommandLine !has "microsoft.com"  // Exclude Windows Update checks
| project
    Timestamp,
    DeviceName,
    AccountName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| sort by Timestamp desc
```

### Query 2: Mshta Executing Remote Content
```kql
// Mshta loading HTA files from the internet or executing inline VBScript
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName =~ "mshta.exe"
| where ProcessCommandLine has_any ("http://", "https://", "javascript:", "vbscript:", ".hta")
| project
    Timestamp,
    DeviceName,
    AccountName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| sort by Timestamp desc
```

### Query 3: Regsvr32 Loading Remote or Unusual DLLs
```kql
// Regsvr32 (Squiblydoo) - loading scriptlets or remote DLLs
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName =~ "regsvr32.exe"
| where ProcessCommandLine has_any ("/s /n /u /i:http", "/i:http", "scrobj.dll", ".sct")
    or ProcessCommandLine matches regex @"regsvr32.*http"
| project
    Timestamp,
    DeviceName,
    AccountName,
    ProcessCommandLine,
    InitiatingProcessFileName
| sort by Timestamp desc
```

### Query 4: BITS Jobs for Data Transfer
```kql
// Background Intelligent Transfer Service used for covert downloads
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName =~ "bitsadmin.exe"
| where ProcessCommandLine has_any ("/transfer", "/create", "/addfile", "/resume", "/complete")
| where ProcessCommandLine has_any ("http://", "https://", "ftp://")
| project
    Timestamp,
    DeviceName,
    AccountName,
    ProcessCommandLine,
    InitiatingProcessFileName
| sort by Timestamp desc
```

### Query 5: Rundll32 Executing Suspicious Content
```kql
// Rundll32 loading DLLs from unusual locations or with suspicious exports
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName =~ "rundll32.exe"
| where ProcessCommandLine has_any (
    "javascript:", "http://", "https://",
    "\\AppData\\", "\\Temp\\", "\\ProgramData\\",
    "shell32.dll,Control_RunDLL",
    "comsvcs.dll,MiniDump"
    )
| where ProcessCommandLine !has "shell32.dll,Control_RunDLL .cpl"  // Legitimate control panel
| project
    Timestamp,
    DeviceName,
    AccountName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| sort by Timestamp desc
```

### Query 6: MSBuild / InstallUtil / RegAsm Abuse
```kql
// .NET framework utilities executing code from unusual locations
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "cmstp.exe")
| where FolderPath !startswith "C:\\Program Files" and FolderPath !startswith "C:\\Windows"
| project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    ProcessCommandLine,
    FolderPath,
    InitiatingProcessFileName
| sort by Timestamp desc
```

### Query 7: LOLBin Network Connections (Anomaly Detection)
```kql
// LOLBins making outbound network connections (often used for C2 or downloads)
let lolbins = dynamic(["certutil.exe", "mshta.exe", "regsvr32.exe", "msiexec.exe",
    "bitsadmin.exe", "wscript.exe", "cscript.exe", "msbuild.exe",
    "installutil.exe", "cmstp.exe", "xwizard.exe"]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ (lolbins)
| where RemoteIPType == "Public"
| summarize
    ConnectionCount = count(),
    UniqueIPs = dcount(RemoteIP),
    RemoteIPs = make_set(RemoteIP, 10),
    RemoteUrls = make_set(RemoteUrl, 10)
    by DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName
| sort by ConnectionCount desc
```

## Analysis Workflow

1. **Execute each query** against 30 days of data
2. **Review results** for anomalous patterns:
   - LOLBin executions from user directories (Desktop, Downloads, AppData)
   - LOLBin processes spawned by Office applications or email clients
   - LOLBin network connections to unknown or low-reputation IPs
   - Command lines with encoded or obfuscated content
3. **Pivot on findings**: For any suspicious result, investigate:
   - Full process tree (parent and child processes)
   - File creation events around the same timestamp
   - Network connections from the same device
   - Whether the same pattern exists on other devices
4. **Document findings** using the outcome classification

## Expected Outcomes

- Identify unauthorized use of LOLBins for payload delivery
- Discover living-off-the-land attack chains not caught by existing rules
- Create new ASR rules or detection queries for observed patterns
- Update ASR exclusion documentation for legitimate LOLBin use cases

## Detection Rule Candidates

After hunting, consider creating scheduled analytics rules for:
- Certutil downloading from non-Microsoft URLs
- Any mshta.exe execution with network activity
- Rundll32 loading DLLs from %TEMP% or %APPDATA%
- LOLBins spawned by Office processes (Word, Excel, Outlook)
