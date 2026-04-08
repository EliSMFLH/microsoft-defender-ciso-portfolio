# Azure Security Baseline with Defender for Cloud

## Purpose

This document defines the security baseline for Azure subscriptions, enforced through Defender for Cloud, Azure Policy, and organizational governance. It covers resource configuration standards, monitoring requirements, and remediation expectations.

## Defender for Cloud Configuration

### Tier Enablement

| Defender Plan | Status | Scope | Rationale |
|---|---|---|---|
| **CSPM (Foundational)** | Enabled | All subscriptions | Free tier — baseline posture assessment |
| **CSPM (Premium)** | Enabled | Production subscriptions | Attack path analysis, governance rules |
| **Defender for Servers (P2)** | Enabled | All VMs/Arc servers | EDR, vulnerability assessment, file integrity |
| **Defender for SQL** | Enabled | All SQL resources | Threat detection, vulnerability assessment |
| **Defender for Storage** | Enabled | All storage accounts | Malware scanning, sensitive data detection |
| **Defender for Key Vault** | Enabled | All Key Vaults | Access anomaly detection |
| **Defender for Containers** | Enabled | All AKS clusters | Runtime protection, image scanning |
| **Defender for App Service** | Enabled | All App Services | Web app threat detection |
| **Defender for DNS** | Enabled | All subscriptions | DNS analytics |
| **Defender for Resource Manager** | Enabled | All subscriptions | Control plane monitoring |
| **Defender for DevOps** | Enabled | All connected repos | IaC scanning, secret detection |

### Environment Settings

```
Auto-provisioning:
  - Log Analytics agent: Enabled (default workspace)
  - Vulnerability assessment: Microsoft Defender Vulnerability Management
  - Guest Configuration: Enabled
  - Agentless scanning: Enabled for VMs and containers

Continuous export:
  - Destination: Sentinel workspace
  - Export: Recommendations, Secure Score, Alerts, Regulatory Compliance

Email notifications:
  - High severity: SOC distribution list
  - Critical severity: SOC + CISO
```

## Azure Policy Baselines

### Identity and Access

| Policy | Effect | Scope |
|---|---|---|
| MFA should be enabled for accounts with owner permissions | Audit | All subscriptions |
| Deprecated accounts with owner permissions should be removed | Audit | All subscriptions |
| External accounts with owner permissions should be removed | Audit | All subscriptions |
| Maximum 3 owners should be designated per subscription | Audit | All subscriptions |

### Network Security

| Policy | Effect | Scope |
|---|---|---|
| Management ports should be closed on VMs | Deny | Production |
| Storage accounts should restrict network access | Deny | All subscriptions |
| SQL servers should use private endpoints | Deny | Production |
| Public network access should be disabled for PaaS services | Deny | Production |
| Subnets should be associated with NSGs | Audit | All subscriptions |
| IP forwarding on VMs should be disabled | Deny | All subscriptions |

### Data Protection

| Policy | Effect | Scope |
|---|---|---|
| Storage accounts should use customer-managed keys for encryption | Audit | Production |
| SQL databases should have TDE enabled | Deny | All subscriptions |
| Key Vault should have soft delete enabled | Deny | All subscriptions |
| Key Vault should have purge protection enabled | Deny | Production |
| Storage accounts should prevent shared key access | Audit | All subscriptions |

### Logging and Monitoring

| Policy | Effect | Scope |
|---|---|---|
| Activity log should be retained for at least 365 days | Audit | All subscriptions |
| Diagnostic settings should be enabled on all resources | DeployIfNotExists | All subscriptions |
| Azure Monitor should collect activity logs from all regions | Audit | All subscriptions |
| Log Analytics workspace should block non-Azure AD-based ingestion | Audit | Sentinel workspace |

### Compute

| Policy | Effect | Scope |
|---|---|---|
| VMs should have endpoint protection installed | Audit | All subscriptions |
| System updates should be installed on machines | Audit | All subscriptions |
| Vulnerabilities in security configuration should be remediated | Audit | All subscriptions |
| Disk encryption should be applied on VMs | Audit | All subscriptions |
| VMs should use managed disks | Deny | All subscriptions |

## Secure Score Targets

| Category | Target Score | Key Actions |
|---|---|---|
| Identity and Access | > 90% | MFA enforcement, PIM, role reviews |
| Networking | > 85% | Private endpoints, NSG rules, JIT access |
| Data | > 85% | Encryption, key management, DLP |
| Compute | > 80% | Patching, endpoint protection, disk encryption |
| IoT | > 75% | Device security, network segmentation |

## Recommendation Remediation SLAs

| Severity | SLA | Escalation |
|---|---|---|
| Critical | 72 hours | Auto-assign to resource owner, escalate to Cloud Team Lead at 48h |
| High | 14 days | Weekly review in cloud security standup |
| Medium | 30 days | Monthly review |
| Low | 90 days | Quarterly review |

## Attack Path Analysis

### Weekly Review Process

1. Navigate to Defender for Cloud > Attack Path Analysis
2. Review all critical attack paths (internet-exposed → high-value target)
3. Prioritize paths with:
   - Internet-facing entry points
   - Paths to data stores with sensitive data
   - Paths traversing identity services
4. Create remediation tasks for top 5 paths
5. Track closure in weekly cloud security standup

## Subscription Governance

### Naming and Tagging Standards

Required tags on all resources:

| Tag | Purpose | Example |
|---|---|---|
| `Environment` | Identify deployment stage | Production, Staging, Development |
| `Owner` | Responsible team | platform-team, app-team-alpha |
| `CostCenter` | Financial tracking | CC-1234 |
| `DataClassification` | Security classification | Public, Internal, Confidential |
| `SecurityContact` | Incident escalation | security@contoso.com |

### Subscription Layout

```
Management Group Hierarchy:
├── Root
│   ├── Platform
│   │   ├── Identity (Entra ID, DNS)
│   │   ├── Management (Logging, Monitoring, Automation)
│   │   └── Connectivity (Hub networks, Firewalls, ExpressRoute)
│   ├── Landing Zones
│   │   ├── Production
│   │   │   ├── Corp (Internal apps)
│   │   │   └── Online (Internet-facing)
│   │   └── Non-Production
│   │       ├── Development
│   │       └── Staging
│   └── Sandbox (Isolated experimentation)
```

Azure Policies are assigned at the management group level and inherited by all child subscriptions. Security baselines cannot be overridden at lower levels.
