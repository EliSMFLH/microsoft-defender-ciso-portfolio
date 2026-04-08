# Security Posture Scorecard

## Purpose

This scorecard tracks the organization's security posture across the Microsoft Defender ecosystem. It provides a structured approach to improving Microsoft Secure Score and Defender for Cloud compliance, with prioritized improvement actions.

## Current Posture Summary

| Domain | Score | Target | Status | Trend |
|---|---|---|---|---|
| **Microsoft Secure Score** | --% | > 80% | -- | -- |
| **Defender for Cloud (Azure)** | --% | > 85% | -- | -- |
| **Defender for Cloud (AWS)** | --% | > 80% | -- | -- |
| **Endpoint Coverage** | --% | > 98% | -- | -- |
| **Identity Security** | --% | 100% MFA | -- | -- |
| **Email Security** | --% | > 90% | -- | -- |

*Fill in current values from your environment dashboards*

---

## Secure Score Improvement Plan

### High-Impact Recommendations

These actions provide the largest Secure Score improvements with manageable implementation effort.

| Priority | Recommendation | Score Impact | Effort | Owner | Status |
|---|---|---|---|---|---|
| 1 | Enable MFA for all users | +10 pts | Medium | Identity Team | -- |
| 2 | Block legacy authentication | +5 pts | Low | Identity Team | -- |
| 3 | Enable ASR rules (block mode) | +8 pts | Medium | Endpoint Team | -- |
| 4 | Enable Safe Attachments for all | +4 pts | Low | Email Team | -- |
| 5 | Designate more than one Global Admin | +2 pts | Low | Identity Team | -- |
| 6 | Enable PIM for privileged roles | +5 pts | Medium | Identity Team | -- |
| 7 | Enable cloud-delivered protection | +3 pts | Low | Endpoint Team | -- |
| 8 | Turn on audit logging | +3 pts | Low | Platform Team | -- |
| 9 | Enable self-service password reset | +2 pts | Low | Identity Team | -- |
| 10 | Enable Conditional Access risk policies | +5 pts | Medium | Identity Team | -- |

### Secure Score Query
```kql
// Track Secure Score over time
SecureScore
| where TimeGenerated > ago(180d)
| project TimeGenerated, Score = CurrentScore, MaxScore
| extend Percentage = round(todouble(Score) / MaxScore * 100, 1)
| summarize AvgScore = avg(Percentage) by bin(TimeGenerated, 7d)
| render timechart with (title="Secure Score Trend")
```

---

## Defender for Cloud Posture

### Compliance by Framework

| Framework | Current | Target | Gap |
|---|---|---|---|
| NIST CSF | --% | > 85% | -- |
| CIS Benchmarks | --% | > 80% | -- |
| PCI DSS | --% | > 90% | -- |
| ISO 27001 | --% | > 85% | -- |
| SOC 2 | --% | > 85% | -- |

### Top Recommendations by Impact

| Severity | Recommendation | Affected Resources | Remediation |
|---|---|---|---|
| Critical | Enable encryption at rest for storage accounts | -- | Azure Policy: deny unencrypted |
| Critical | Restrict public network access to PaaS services | -- | Private endpoints |
| High | Enable diagnostic logging on all resources | -- | Azure Policy: deploy-if-not-exists |
| High | Enable Defender for SQL on all servers | -- | Enable in Defender for Cloud |
| High | Restrict SSH/RDP from internet | -- | NSG rules / Just-in-Time VM Access |
| Medium | Enable soft delete for Key Vault | -- | Azure Policy |
| Medium | Enable threat detection for storage | -- | Defender for Storage |

### Posture Query
```kql
// Defender for Cloud recommendation compliance
SecurityRecommendation
| where TimeGenerated > ago(1d)
| summarize
    Total = count(),
    Healthy = countif(RecommendationState == "Healthy"),
    Unhealthy = countif(RecommendationState == "Unhealthy")
    by RecommendationSeverity
| extend CompliancePercent = round(todouble(Healthy) / Total * 100, 1)
| sort by RecommendationSeverity asc
```

---

## Endpoint Security Posture

### MDE TVM Dashboard

| Metric | Current | Target |
|---|---|---|
| **Exposure Score** | --/100 | < 30 |
| **Devices with Critical Vulnerabilities** | -- | 0 (within SLA) |
| **Average Patch Latency (Critical)** | -- days | < 3 days |
| **Average Patch Latency (High)** | -- days | < 14 days |
| **ASR Rules in Block Mode** | --% of devices | 100% |
| **Tamper Protection Enabled** | --% of devices | 100% |

### Vulnerability Aging Query
```kql
DeviceTvmSoftwareVulnerabilities
| where Timestamp > ago(1d)
| where VulnerabilitySeverityLevel == "Critical"
| extend DaysSincePublished = datetime_diff('day', now(), CvePublishedDate)
| summarize
    VulnCount = dcount(CveId),
    AvgAgeDays = avg(DaysSincePublished),
    OldestDays = max(DaysSincePublished)
    by DeviceName
| where AvgAgeDays > 3
| sort by VulnCount desc
| take 20
```

---

## Identity Security Posture

| Metric | Current | Target |
|---|---|---|
| **MFA Registration** | --% | 100% |
| **Phishing-Resistant MFA (Admins)** | --% | 100% |
| **Legacy Auth Blocked** | Yes/No | Yes |
| **PIM Enabled for All Admin Roles** | Yes/No | Yes |
| **Standing Global Admin Count** | -- | 0 (all via PIM) |
| **Stale Accounts (90+ days inactive)** | -- | 0 |
| **Guest Account Review** | Last: -- | Quarterly |

---

## Improvement Tracking

### Monthly Scorecard Review Process

1. **Week 1**: Collect current metrics from all dashboards
2. **Week 2**: Review with domain owners (Endpoint, Identity, Cloud, Email)
3. **Week 3**: Prioritize improvement actions for the coming month
4. **Week 4**: Executive report delivery

### Score History

| Month | Secure Score | Cloud Compliance | Endpoint Coverage | Notes |
|---|---|---|---|---|
| Jan 2026 | --% | --% | --% | Baseline |
| Feb 2026 | --% | --% | --% | |
| Mar 2026 | --% | --% | --% | |
| Apr 2026 | --% | --% | --% | |

---

## Benchmark Targets

### Industry Benchmarks (Enterprise)

| Metric | Bottom Quartile | Median | Top Quartile | Our Target |
|---|---|---|---|---|
| Secure Score | < 40% | 55% | > 75% | > 80% |
| MTTD (Critical) | > 24 hours | 4 hours | < 1 hour | < 1 hour |
| MTTR (Critical) | > 48 hours | 8 hours | < 4 hours | < 4 hours |
| Phishing Fail Rate | > 20% | 12% | < 5% | < 10% |
| Patch SLA Compliance | < 60% | 75% | > 90% | > 95% |
