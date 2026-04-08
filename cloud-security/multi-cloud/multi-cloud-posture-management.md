# Multi-Cloud Security Posture Management

## Purpose

This document outlines the strategy for extending Microsoft Defender for Cloud's security posture management capabilities across Azure, AWS, and GCP environments, providing a single-pane-of-glass view for the CISO.

## Multi-Cloud Architecture

```
┌─────────────────────────────────────────────────────────┐
│              Microsoft Defender for Cloud                │
│              (Unified Security Posture)                  │
│                                                         │
│  ┌──────────┐    ┌──────────┐    ┌──────────┐          │
│  │  Azure   │    │   AWS    │    │   GCP    │          │
│  │  Native  │    │ Connector│    │ Connector│          │
│  └────┬─────┘    └────┬─────┘    └────┬─────┘          │
│       │               │               │                 │
│  ┌────▼───────────────▼───────────────▼────┐           │
│  │     Unified Recommendations Dashboard    │           │
│  │     Regulatory Compliance (cross-cloud)  │           │
│  │     Attack Path Analysis                 │           │
│  │     Security Governance                  │           │
│  └──────────────────────────────────────────┘           │
└─────────────────────────────────────────────────────────┘
```

## Connector Setup

### AWS Connector

**Prerequisites**:
- AWS Organizations access or individual account access
- CloudFormation stack deployment for role creation

**Capabilities Enabled**:

| Capability | Plan | What It Provides |
|---|---|---|
| CSPM (Foundational) | Free | Security recommendations for AWS resources |
| CSPM (Premium) | Paid | Attack path analysis, governance, agentless scanning |
| Defender for Servers | Paid | MDE on EC2 instances, vulnerability assessment |
| Defender for Containers | Paid | EKS runtime protection, ECR image scanning |
| Defender for SQL | Paid | RDS threat detection |
| Sensitive Data Discovery | Paid | S3 bucket sensitive data scanning |

**AWS-Specific Recommendations**:
- S3 buckets should not be publicly accessible
- CloudTrail should be enabled across all regions
- Root account should have MFA enabled
- Default VPC security groups should restrict all traffic
- IAM policies should not allow full administrative privileges
- RDS instances should not be publicly accessible
- EBS volumes should be encrypted

### GCP Connector

**Prerequisites**:
- GCP Organization access
- Service account with Security Reviewer role

**Capabilities Enabled**:

| Capability | Plan | What It Provides |
|---|---|---|
| CSPM (Foundational) | Free | Security recommendations for GCP resources |
| CSPM (Premium) | Paid | Attack path analysis, agentless scanning |
| Defender for Servers | Paid | MDE on GCE instances |
| Defender for Containers | Paid | GKE runtime protection, Artifact Registry scanning |

**GCP-Specific Recommendations**:
- Cloud Storage buckets should not be publicly accessible
- Cloud Audit Logs should be configured for all services
- Service account keys should be rotated within 90 days
- Compute instances should not use default service accounts
- VPC firewall rules should not allow SSH from 0.0.0.0/0
- Cloud SQL instances should not have public IPs
- Binary Authorization should be enabled for GKE

## Cross-Cloud Compliance Dashboard

### Unified Framework Mapping

| Framework Control | Azure Check | AWS Check | GCP Check |
|---|---|---|---|
| **Encryption at rest** | Storage Account encryption | S3 default encryption, EBS encryption | Cloud Storage encryption, Persistent Disk encryption |
| **Network isolation** | Private endpoints, NSGs | VPC security groups, NACLs | VPC firewall rules, Private Google Access |
| **Identity MFA** | Entra ID Conditional Access | IAM MFA, SSO | Cloud Identity MFA, BeyondCorp |
| **Logging enabled** | Diagnostic settings | CloudTrail, VPC Flow Logs | Cloud Audit Logs, VPC Flow Logs |
| **Public access blocked** | Storage/SQL public access deny | S3 Block Public Access, RDS private | Cloud Storage IAM, Cloud SQL private IP |
| **Vulnerability management** | Defender for Servers TVM | Inspector, Defender for Servers | Security Command Center, Defender for Servers |

### Compliance Score Tracking

| Cloud | Framework | Current | Target | Gap |
|---|---|---|---|---|
| Azure | NIST CSF | --% | > 85% | -- |
| AWS | NIST CSF | --% | > 80% | -- |
| GCP | NIST CSF | --% | > 80% | -- |
| Azure | CIS Benchmark | --% | > 85% | -- |
| AWS | CIS Benchmark | --% | > 80% | -- |
| GCP | CIS Benchmark | --% | > 80% | -- |

## Governance Rules

### Auto-Assignment

Configure Defender for Cloud governance rules to automatically assign remediation tasks:

| Rule | Scope | Severity | Owner | Grace Period |
|---|---|---|---|---|
| Azure production critical findings | Azure Prod subscriptions | Critical | Cloud Team Lead | 72 hours |
| AWS critical findings | All AWS accounts | Critical | AWS Platform Owner | 72 hours |
| GCP critical findings | All GCP projects | Critical | GCP Platform Owner | 72 hours |
| Cross-cloud high findings | All environments | High | Respective cloud owner | 14 days |

### Exemption Process

When a recommendation cannot be remediated:
1. Request exemption via governance workflow
2. Provide business justification and compensating controls
3. Set expiration date (maximum 6 months)
4. CISO approval required for Critical/High exemptions
5. Review all exemptions quarterly

## Cross-Cloud Security Operations

### Unified Alerting

All Defender for Cloud alerts from all connected clouds flow into Microsoft Sentinel:
- Azure alerts: native connector
- AWS alerts: via Defender for Cloud connector
- GCP alerts: via Defender for Cloud connector

### Alert Correlation

```kql
// Cross-cloud alert summary
SecurityAlert
| where TimeGenerated > ago(7d)
| where ProductName == "Azure Security Center"
| extend CloudProvider = case(
    ResourceId has "/subscriptions/", "Azure",
    ResourceId has "arn:aws", "AWS",
    ResourceId has "projects/", "GCP",
    "Unknown"
    )
| summarize
    AlertCount = count(),
    HighSev = countif(AlertSeverity == "High"),
    MedSev = countif(AlertSeverity == "Medium")
    by CloudProvider
| sort by AlertCount desc
```

## Multi-Cloud Risk Prioritization

### Priority Matrix

| Priority | Criteria | Action |
|---|---|---|
| **P0** | Internet-exposed with critical vulnerability AND sensitive data | Remediate immediately (24h) |
| **P1** | Internet-exposed with critical vulnerability | Remediate within 72h |
| **P2** | Internal resource with critical vulnerability | Remediate within 14d |
| **P3** | Misconfiguration without active exploitation path | Remediate within 30d |

### Attack Path Focus Areas

1. Internet → Compute → Data Store (any cloud)
2. Internet → Kubernetes → Secrets/Data
3. Overprivileged identity → Cross-cloud lateral movement
4. Public storage → Sensitive data exposure
