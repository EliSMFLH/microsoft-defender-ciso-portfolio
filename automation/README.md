# Automation Strategy

## Purpose

This directory contains security automation artifacts for operationalizing the Microsoft Defender ecosystem. Automation reduces mean time to respond (MTTR), eliminates repetitive SOC tasks, and ensures consistent incident handling.

## Automation Philosophy

1. **Automate the obvious**: High-confidence, high-severity alerts should trigger immediate containment
2. **Enrich everything**: Every alert should be automatically enriched with context before analyst review
3. **Human-in-the-loop for ambiguity**: Medium-confidence detections notify and recommend, but don't auto-act
4. **Measure and improve**: Track automation execution metrics to identify optimization opportunities

## Automation Tiers

| Tier | Confidence | Action | Example |
|---|---|---|---|
| **Tier 1: Full Auto** | High confidence, high severity | Contain + notify | Ransomware indicators → isolate device |
| **Tier 2: Semi-Auto** | Medium confidence | Enrich + recommend | Suspicious login → gather context, notify SOC |
| **Tier 3: Manual** | Low confidence | Alert only | Anomalous but potentially benign activity |

## Contents

### PowerShell Scripts
- [defender-health-check.ps1](powershell/defender-health-check.ps1) - Audit endpoint health and MDE onboarding coverage
- [incident-export.ps1](powershell/incident-export.ps1) - Export Defender incidents to CSV for executive reporting

### SOAR Playbooks (Azure Logic Apps)
- [auto-isolate-endpoint.json](soar-playbooks/auto-isolate-endpoint.json) - Automatically isolate endpoints on critical alerts
- [phishing-response.json](soar-playbooks/phishing-response.json) - End-to-end phishing triage and remediation

## Deployment

### PowerShell Prerequisites
- PowerShell 7.x or later
- Microsoft Graph PowerShell SDK (`Install-Module Microsoft.Graph`)
- Appropriate API permissions (see individual script headers)

### Logic App Deployment
1. Import the JSON template in Azure Portal > Logic Apps
2. Configure the managed identity with required permissions
3. Authorize API connections (Sentinel, Microsoft 365 Defender, Teams)
4. Enable the Logic App and configure the trigger (Sentinel alert/incident)

## Monitoring Automation Health

Track these metrics for each playbook:
- **Execution success rate**: Target > 99%
- **Mean execution time**: Track for latency creep
- **False positive rate**: Automated actions that required manual reversal
- **Coverage**: Percentage of qualifying alerts handled by automation
