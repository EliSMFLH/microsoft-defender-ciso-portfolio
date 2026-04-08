# Data Flow Diagrams

## Purpose

This document maps the flow of security telemetry from source through detection, correlation, and response. Understanding data flow is critical for ensuring complete visibility, managing ingestion costs, and optimizing detection latency.

## End-to-End Telemetry Flow

```
┌──────────────┐    ┌──────────────┐    ┌──────────────┐    ┌──────────────┐
│  Endpoints   │    │  Identity    │    │  Email &     │    │  Cloud       │
│  (Windows,   │    │  (AD, Entra  │    │  Collab      │    │  Workloads   │
│   macOS,     │    │   ID)        │    │  (Exchange,  │    │  (Azure,     │
│   Linux)     │    │              │    │   Teams,     │    │   AWS, GCP)  │
│              │    │              │    │   SharePoint)│    │              │
└──────┬───────┘    └──────┬───────┘    └──────┬───────┘    └──────┬───────┘
       │                   │                   │                   │
       ▼                   ▼                   ▼                   ▼
┌──────────────┐    ┌──────────────┐    ┌──────────────┐    ┌──────────────┐
│  MDE Sensor  │    │  MDI Sensor  │    │  MDO         │    │  Defender    │
│              │    │  (DC-based)  │    │  Filtering   │    │  for Cloud   │
│  Process,    │    │              │    │  Stack       │    │  Agents/     │
│  Network,    │    │  LDAP, Kerberos   │              │    │  Agentless   │
│  File,       │    │  NTLM, DNS   │    │  Detonation, │    │              │
│  Registry    │    │  events      │    │  URL scan,   │    │  CSPM,       │
│  telemetry   │    │              │    │  heuristics  │    │  CWP scans   │
└──────┬───────┘    └──────┬───────┘    └──────┬───────┘    └──────┬───────┘
       │                   │                   │                   │
       └───────────┬───────┴───────────┬───────┘                   │
                   │                   │                           │
                   ▼                   │                           │
       ┌───────────────────────┐       │                           │
       │  Microsoft 365        │       │                           │
       │  Defender (XDR)       │◄──────┘                           │
       │                       │                                   │
       │  - Incident           │                                   │
       │    correlation        │                                   │
       │  - Automated          │                                   │
       │    investigation      │                                   │
       │  - Advanced hunting   │                                   │
       └───────────┬───────────┘                                   │
                   │                                               │
                   ▼                                               │
       ┌───────────────────────────────────────────────────────────▼──┐
       │                   Microsoft Sentinel                         │
       │                   (Log Analytics Workspace)                  │
       │                                                              │
       │  Tables:                                                     │
       │  - DeviceEvents, DeviceProcessEvents, DeviceNetworkEvents    │
       │  - IdentityLogonEvents, IdentityDirectoryEvents              │
       │  - EmailEvents, EmailAttachmentInfo, UrlClickEvents          │
       │  - SecurityAlert, SecurityRecommendation                     │
       │  - SigninLogs, AuditLogs                                     │
       │  - AzureActivity                                             │
       │                                                              │
       │  ┌─────────────┐  ┌──────────────┐  ┌───────────────┐       │
       │  │ Analytics    │  │ Workbooks    │  │ Automation    │       │
       │  │ Rules        │  │ (Dashboards) │  │ Rules         │       │
       │  └──────┬──────┘  └──────────────┘  └───────┬───────┘       │
       └─────────┼────────────────────────────────────┼───────────────┘
                 │                                    │
                 ▼                                    ▼
       ┌─────────────────┐                 ┌──────────────────┐
       │  Incidents &    │                 │  Logic Apps /    │
       │  Alerts         │                 │  SOAR Playbooks  │
       │                 │                 │                  │
       │  → SOC Triage   │                 │  → Auto-isolate  │
       │  → Investigation│                 │  → Block user    │
       │  → Escalation   │                 │  → Send alert    │
       └─────────────────┘                 │  → Create ticket │
                                           └──────────────────┘
```

## Data Volume Planning

### Estimated Daily Ingestion by Source

| Data Source | Estimated Volume (10k endpoints) | Retention |
|---|---|---|
| Defender for Endpoint | 5-15 GB/day | 30 days (MDE) + Sentinel |
| Defender for Identity | 0.5-2 GB/day | 180 days (MDI) + Sentinel |
| Defender for Office 365 | 1-5 GB/day | 30 days (MDO) + Sentinel |
| Entra ID Sign-in/Audit | 1-3 GB/day | 30 days (Entra) + Sentinel |
| Azure Activity | 0.1-0.5 GB/day | 90 days (Azure) + Sentinel |
| Defender for Cloud | 0.5-2 GB/day | Sentinel |

### Cost Optimization Strategies

1. **Basic Logs tier** for high-volume, low-query tables (e.g., raw network flow)
2. **Commitment tiers** for predictable daily volumes (100 GB/day = ~50% discount)
3. **Data Collection Rules (DCR)** to filter/transform before ingestion
4. **Workspace-level retention** set to 90 days; archive tier for 1-year compliance
5. **Summary rules** to pre-aggregate data for dashboards (reduce query costs)

## Alert Routing

### Severity-Based Response Matrix

| Severity | Source Example | Response SLA | Automation |
|---|---|---|---|
| **Informational** | Suspicious but benign activity | 24 hours | Log only |
| **Low** | Single failed auth anomaly | 8 hours | Enrich + assign |
| **Medium** | ASR rule triggered, suspicious OAuth consent | 4 hours | Enrich + notify SOC |
| **High** | Credential dumping detected, ransomware indicators | 1 hour | Auto-isolate + page SOC |
| **Critical** | Active breach indicators, domain admin compromise | 15 minutes | Auto-isolate + disable account + page CISO |

## Retention and Compliance

### Retention Strategy

| Tier | Duration | Storage | Use Case |
|---|---|---|---|
| **Hot (Analytics)** | 90 days | Log Analytics | Active hunting, dashboards, alerting |
| **Archive** | 1 year | Log Analytics Archive | Compliance, forensic investigation |
| **Long-term** | 7 years | Azure Storage (cold) | Regulatory retention (SOX, HIPAA) |

### Compliance Considerations
- PCI DSS requires 1 year of audit log retention, 3 months immediately accessible
- HIPAA requires 6 years of access log retention
- SOX requires 7 years of financial system audit trails
- Configure immutable storage for legal hold scenarios
