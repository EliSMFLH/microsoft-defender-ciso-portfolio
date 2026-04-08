# Executive Security KPIs

## Purpose

This document defines the key performance indicators (KPIs) that the CISO reports to executive leadership. Each metric is sourced from the Microsoft Defender ecosystem and can be visualized through Sentinel workbooks or Power BI dashboards.

## KPI Dashboard Overview

### Tier 1: Board-Level Metrics (Monthly)

These metrics answer: "How secure are we?"

| KPI | Definition | Target | Source |
|---|---|---|---|
| **Overall Security Posture Score** | Microsoft Secure Score percentage | > 80% | Microsoft 365 Defender |
| **Mean Time to Detect (MTTD)** | Average time from compromise to first alert | < 1 hour (critical) | Sentinel incident data |
| **Mean Time to Respond (MTTR)** | Average time from detection to containment | < 4 hours (critical) | Sentinel incident data |
| **Critical Vulnerability Exposure** | Count of unpatched critical CVEs beyond SLA | 0 within 72h SLA | MDE TVM |
| **Compliance Score** | Defender for Cloud regulatory compliance % | > 85% | Defender for Cloud |
| **Phishing Resilience Rate** | % of users who pass simulation | > 90% | MDO Attack Simulation |

### Tier 2: CISO Operational Metrics (Weekly)

| KPI | Definition | Target | Source |
|---|---|---|---|
| **Endpoint Coverage** | % of devices onboarded to MDE with healthy sensor | > 98% | MDE Device Inventory |
| **MFA Coverage** | % of users with MFA registered and enforced | 100% | Entra ID Reports |
| **Incident Volume** | Weekly incident count by severity | Trending down | Sentinel |
| **Alert True Positive Rate** | % of alerts classified as true positive | > 70% | Sentinel incident classification |
| **Automation Coverage** | % of incidents with automated initial response | > 80% | SOAR execution metrics |
| **Open High/Critical Findings** | Unresolved Defender for Cloud recommendations | < 10 | Defender for Cloud |
| **Privileged Access Compliance** | % of admin roles using PIM (no standing access) | 100% | Entra ID PIM |

### Tier 3: SOC Operational Metrics (Daily)

| KPI | Definition | Target | Source |
|---|---|---|---|
| **Alert Queue Depth** | Unreviewed alerts older than SLA | 0 beyond SLA | Sentinel |
| **Incidents per Analyst** | Active incidents per SOC analyst | < 15 | Sentinel |
| **Playbook Execution Success Rate** | % of SOAR playbook runs that succeed | > 99% | Logic App metrics |
| **Hunting Findings per Week** | New detections from proactive hunting | > 2 | Hunting log |
| **Threat Intel Indicators Active** | Custom IOCs in MDE indicator list | Tracked | MDE Indicators |

---

## Sentinel Workbook Queries

### Secure Score Trend
```kql
SecureScore
| where TimeGenerated > ago(90d)
| summarize Score = avg(Score) by bin(TimeGenerated, 1d)
| render timechart
```

### MTTD Calculation
```kql
SecurityIncident
| where TimeGenerated > ago(30d)
| where Severity in ("High", "Critical")
| extend DetectionTime = TimeGenerated
| extend FirstActivityTime = todatetime(AdditionalData.["firstActivityTimeUtc"])
| extend MTTD_Hours = datetime_diff('hour', DetectionTime, FirstActivityTime)
| summarize AvgMTTD = avg(MTTD_Hours), MedianMTTD = percentile(MTTD_Hours, 50) by bin(TimeGenerated, 7d)
| render timechart
```

### MTTR Calculation
```kql
SecurityIncident
| where TimeGenerated > ago(30d)
| where Status == "Closed"
| extend CreatedTime = CreatedTime
| extend ClosedTime = ClosedTime
| extend MTTR_Hours = datetime_diff('hour', ClosedTime, CreatedTime)
| summarize AvgMTTR = avg(MTTR_Hours), MedianMTTR = percentile(MTTR_Hours, 50) by bin(TimeGenerated, 7d)
| render timechart
```

### Incident Volume by Severity
```kql
SecurityIncident
| where TimeGenerated > ago(90d)
| summarize Count = count() by Severity, bin(TimeGenerated, 7d)
| render columnchart
```

### Endpoint Onboarding Coverage
```kql
DeviceInfo
| where Timestamp > ago(1d)
| summarize arg_max(Timestamp, *) by DeviceId
| summarize
    Total = count(),
    Healthy = countif(OnboardingStatus == "Onboarded" and SensorHealthState == "Active"),
    Unhealthy = countif(SensorHealthState != "Active")
| extend CoveragePercent = round(todouble(Healthy) / Total * 100, 1)
```

### Alert Classification Distribution
```kql
SecurityIncident
| where TimeGenerated > ago(30d)
| where Classification != ""
| summarize Count = count() by Classification
| render piechart
```

---

## Reporting Cadence

| Report | Audience | Frequency | Format |
|---|---|---|---|
| Security Posture Summary | Board of Directors | Quarterly | Executive slide deck |
| CISO Monthly Report | CIO, CFO, CEO | Monthly | 2-page summary + dashboard |
| SOC Weekly Brief | CISO, Security Leadership | Weekly | Sentinel workbook |
| Daily Operations Report | SOC Team | Daily | Automated Sentinel workbook |
| Incident Report | Varies by severity | Per incident | PIR template |

## Dashboard Design Principles

1. **Lead with outcomes**: Show risk reduction, not activity volume
2. **Trend over snapshots**: Always show directional movement (improving/declining)
3. **Benchmark against targets**: Every metric should have a goal line
4. **Actionable context**: Each metric should drive a clear next action
5. **Consistent cadence**: Same format, same time, builds executive confidence
