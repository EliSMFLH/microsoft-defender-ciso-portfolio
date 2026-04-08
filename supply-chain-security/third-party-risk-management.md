# Third-Party and Supply Chain Risk Management

## Purpose

This document outlines the strategy for managing third-party and supply chain security risks using Microsoft Defender for Cloud Apps, Defender for DevOps, and supporting governance processes.

## Third-Party Risk Categories

| Category | Risk | Microsoft Defender Control |
|---|---|---|
| **SaaS Applications** | Data exposure, unauthorized access | Defender for Cloud Apps (MDA) |
| **OAuth/API Integrations** | Persistent access, permission creep | MDA App Governance |
| **Open Source Dependencies** | Vulnerable libraries, supply chain attacks | Defender for DevOps |
| **Cloud Service Providers** | Misconfiguration, shared responsibility gaps | Defender for Cloud |
| **Managed Service Providers** | Privileged access, lateral movement | Entra ID B2B + Conditional Access |

## SaaS Application Governance

### Cloud Discovery and Shadow IT

**Defender for Cloud Apps** provides visibility into all cloud services accessed by users:

1. **Discovery Methods**:
   - Firewall/proxy log integration (automated upload)
   - Defender for Endpoint integration (per-device cloud app discovery)
   - Microsoft 365 Defender cloud app signals

2. **App Risk Scoring**:
   MDA rates apps on 90+ risk factors including:
   - Security (encryption, MFA support, data-at-rest encryption)
   - Compliance (SOC 2, ISO 27001, GDPR compliance)
   - Legal (data ownership, ToS terms)

3. **App Classification**:

| Classification | Criteria | Action |
|---|---|---|
| **Sanctioned** | Approved by IT, meets security requirements | Monitor, apply session policies |
| **Monitored** | Under evaluation, limited use acceptable | Track usage, assess risk |
| **Unsanctioned** | Does not meet security requirements | Block via MDE network protection |

### OAuth App Governance

| Policy | Configuration | Action |
|---|---|---|
| Block apps with low trust | Community trust score < 50 | Auto-revoke consent |
| Alert on high-privilege consents | Mail.ReadWrite, Files.ReadWrite.All | Notify SOC, require admin review |
| Block unused apps | No sign-in for 90 days | Disable, notify app owner |
| Restrict publisher types | Unverified publishers | Require admin consent workflow |
| Monitor app credential changes | New secrets/certificates added | Alert to SOC |

### Admin Consent Workflow

```
User requests app consent
         │
         ▼
┌─────────────────────────┐
│ Consent request submitted│
│ to admin approval queue  │
└────────┬────────────────┘
         │
         ▼
┌─────────────────────────┐
│ Security team reviews:   │
│ - App publisher          │
│ - Requested permissions  │
│ - MDA risk score         │
│ - Business justification │
└────────┬────────────────┘
         │
    ┌────┴────┐
  Approve   Deny
    │         │
    ▼         ▼
 Grant      Notify user
 consent    with reason
 + monitor
```

## Software Supply Chain Security

### Defender for DevOps

**Capabilities**:
- Infrastructure as Code (IaC) scanning for Terraform, ARM, Bicep, CloudFormation
- Container image vulnerability scanning
- Secret detection in code repositories
- Open source dependency scanning (SCA)
- Code-to-cloud context (trace vulnerabilities to deployed resources)

### Dependency Management Policy

| Requirement | Implementation |
|---|---|
| Known vulnerable packages blocked | Dependabot/GitHub Advanced Security alerts |
| License compliance checked | Block copyleft licenses in proprietary code |
| Dependency pinning | All production dependencies pinned to specific versions |
| Regular updates | Monthly dependency update review cycle |
| Private registry | Internal package registry for approved packages |
| SBOM generation | Software Bill of Materials for all production releases |

### CI/CD Security Gates

```
Code Commit
    │
    ▼
┌──────────────────┐
│ Pre-Commit Hooks  │ Secret detection (pre-commit)
└────────┬─────────┘
         │
         ▼
┌──────────────────┐
│ Build Pipeline    │
│ ├─ SAST scan     │ Static analysis
│ ├─ SCA scan      │ Dependency vulnerabilities
│ ├─ IaC scan      │ Infrastructure misconfigurations
│ ├─ Secret scan   │ Leaked credentials
│ └─ Container scan│ Image vulnerabilities
└────────┬─────────┘
         │
    ┌────┴────┐
  Pass      Fail
    │         │
    ▼         ▼
  Deploy    Block +
  to staging notify dev
    │
    ▼
┌──────────────────┐
│ Pre-Production    │
│ ├─ DAST scan     │ Dynamic testing
│ └─ Penetration   │ Security testing
│     test         │
└────────┬─────────┘
         │
         ▼
    Deploy to production
```

## Vendor Risk Assessment

### Assessment Questionnaire (Key Areas)

| Domain | Key Questions |
|---|---|
| **Data Handling** | Where is our data stored? Encrypted at rest/in transit? Retention/deletion? |
| **Access Control** | How is access to our data controlled? MFA required? RBAC implemented? |
| **Incident Response** | Breach notification SLA? IR plan tested? Will we be notified? |
| **Compliance** | SOC 2 Type II? ISO 27001? Industry-specific certifications? |
| **Business Continuity** | RPO/RTO? DR testing frequency? Multi-region? |
| **Personnel** | Background checks? Security training? Privileged access management? |
| **Sub-processors** | Who are they? Same security requirements? Notification on changes? |

### Vendor Risk Tiers

| Tier | Criteria | Assessment Frequency | Controls |
|---|---|---|---|
| **Critical** | Processes sensitive data, deep integration, hard to replace | Annual + continuous monitoring | Full assessment, SOC 2 review, penetration test |
| **High** | Moderate data access, important business function | Annual assessment | Questionnaire + evidence review |
| **Medium** | Limited data access, supplementary function | Biennial assessment | Self-assessment questionnaire |
| **Low** | No data access, commodity service | Risk acceptance | Standard terms review |

### Continuous Monitoring via Defender

| Signal | Source | What It Detects |
|---|---|---|
| Anomalous app behavior | MDA App Governance | Unusual data access patterns from connected apps |
| OAuth permission changes | Entra ID Audit Logs | Apps requesting additional permissions |
| Vendor IP reputation | MDE Threat Intelligence | Vendor infrastructure associated with threats |
| Certificate/domain changes | MDA | SSL certificate changes, domain ownership changes |
| Compliance status changes | Manual / Third-party feeds | SOC 2 report expiration, breach disclosures |

## Incident Response for Third-Party Compromise

### If a Vendor Reports a Breach

1. **Assess exposure**: What data/access does this vendor have?
2. **Contain**: Revoke OAuth tokens, disable API connections, block network access
3. **Investigate**: Review MDA logs for anomalous activity from vendor's app/IP
4. **Communicate**: Notify affected internal teams, legal, and privacy officer
5. **Remediate**: Rotate any shared credentials, review access post-restoration
6. **Document**: Update vendor risk assessment with incident details

### If You Detect Anomalous Vendor Behavior

1. **Verify**: Contact vendor security team to validate the activity
2. **Contain**: If unverified, immediately revoke access
3. **Investigate**: Full review of vendor app activity in MDA
4. **Escalate**: If confirmed compromise, treat as security incident
