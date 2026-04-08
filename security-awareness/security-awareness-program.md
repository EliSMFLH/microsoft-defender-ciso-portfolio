# Security Awareness Program

## Purpose

This document outlines a security awareness program leveraging Microsoft Defender for Office 365 Attack Simulation Training and complementary tools to build a human firewall against social engineering attacks.

## Program Strategy

### Objectives
1. Reduce phishing susceptibility rate to < 5% within 12 months
2. Achieve 95%+ completion rate on mandatory security training
3. Increase user reporting of suspicious emails by 50%
4. Establish security as a shared organizational responsibility

### Target Audiences

| Audience | Risk Profile | Training Focus | Frequency |
|---|---|---|---|
| All employees | Baseline | Phishing, password hygiene, data handling | Quarterly |
| Executives / VIPs | High (BEC target) | BEC, CEO fraud, social engineering | Monthly simulation |
| Finance / HR | High (data access) | Wire fraud, W-2 scams, invoice manipulation | Monthly simulation |
| IT / Developers | High (privileged access) | Supply chain attacks, credential security, MFA | Quarterly + targeted |
| New hires | Onboarding | Full security orientation | Within first week |
| Contractors / Vendors | External risk | Data handling, acceptable use, reporting | Annual |

## Attack Simulation Training (MDO)

### Simulation Calendar

| Month | Simulation Type | Technique | Target | Difficulty |
|---|---|---|---|---|
| Jan | Credential Harvest | Fake password reset | All users | Easy |
| Feb | Link to Malware | Fake invoice link | Finance, HR | Medium |
| Mar | Drive-by URL | Fake software update | IT, Developers | Medium |
| Apr | Credential Harvest | Fake SSO login | All users | Hard |
| May | OAuth Consent | Fake app consent | All users | Medium |
| Jun | QR Code Phishing | Fake MFA QR code | All users | Hard |
| Jul | BEC / CEO Fraud | Impersonation email | Finance VIPs | Hard |
| Aug | Credential Harvest | Fake HR benefits portal | All users | Medium |
| Sep | Spear Phishing | Targeted industry lure | Executives | Hard |
| Oct | Link to Malware | Fake shared document | All users | Easy |
| Nov | Voice Phishing (Vishing) | Fake helpdesk call | Random sample | Hard |
| Dec | Credential Harvest | Holiday-themed scam | All users | Medium |

### Simulation Configuration

**MDO Attack Simulation Settings**:
- Payload source: Microsoft curated + custom organizational templates
- Landing page: Custom branded education page with:
  - What they missed (red flags in the email)
  - How to spot phishing
  - How to report suspicious emails
  - Link to mandatory micro-training (5 minutes)
- Repeat offender workflow: Additional training assigned after 2 failures in 3 months
- Exclusions: None — executives and security team participate

### Metrics and Thresholds

| Metric | Green | Yellow | Red |
|---|---|---|---|
| **Click rate (organization)** | < 5% | 5-15% | > 15% |
| **Click rate (department)** | < 8% | 8-20% | > 20% |
| **Report rate** | > 30% | 15-30% | < 15% |
| **Training completion** | > 95% | 85-95% | < 85% |
| **Repeat clickers** | < 2% | 2-5% | > 5% |

### Repeat Clicker Escalation

| Strike | Action |
|---|---|
| 1st click | Automatic training assignment (5-min micro-module) |
| 2nd click (within 90 days) | Extended training module (15 min) + manager notification |
| 3rd click (within 180 days) | 1-on-1 with security team + additional Conditional Access controls |
| Persistent (4+ in 12 months) | HR notification, potential access restrictions |

## Training Content Framework

### Core Modules (Mandatory - Annual)

| Module | Duration | Topics |
|---|---|---|
| **Phishing Fundamentals** | 15 min | Email red flags, URL inspection, attachment safety |
| **Password and MFA** | 10 min | Strong passwords, MFA importance, MFA fatigue awareness |
| **Data Handling** | 10 min | Classification, sharing rules, removable media |
| **Incident Reporting** | 5 min | How to report (Outlook button, SOC email, phone) |
| **Physical Security** | 5 min | Tailgating, clean desk, visitor management |

### Role-Based Modules (Targeted)

| Audience | Module | Topics |
|---|---|---|
| Executives | **BEC Awareness** | CEO fraud, impersonation, verification procedures |
| Finance | **Payment Fraud** | Wire transfer verification, vendor change requests |
| HR | **Social Engineering** | Pretexting, W-2 scams, PII protection |
| IT / Developers | **Technical Threats** | Supply chain, credential management, API security |

## User Reporting Workflow

### Report a Phishing Email

```
User clicks "Report Message" button in Outlook
         │
         ▼
┌─────────────────────────┐
│ Email sent to            │
│ shared mailbox:          │
│ phishing@contoso.com     │
└────────┬────────────────┘
         │
         ▼
┌─────────────────────────┐
│ MDO Admin Submission     │
│ - Auto-classification    │
│ - Detonation analysis    │
│ - Threat Intel check     │
└────────┬────────────────┘
         │
    ┌────┴────┐
    ▼         ▼
 Phish     Not Phish
    │         │
    ▼         ▼
 Purge     Thank user
 from all   for reporting
 mailboxes
```

### Positive Reinforcement
- Thank-you email sent automatically when a user correctly reports a simulation
- Monthly "Security Champion" recognition for departments with lowest click rates
- Quarterly newsletter highlighting top reporters

## Program Governance

### Roles and Responsibilities

| Role | Responsibility |
|---|---|
| **CISO** | Program sponsor, executive reporting, budget |
| **Security Awareness Lead** | Program design, content creation, metrics |
| **SOC** | Reported email triage, threat analysis |
| **HR** | Policy enforcement, repeat clicker escalation |
| **Department Managers** | Ensure team completion, support culture |
| **IT Communications** | Newsletter distribution, intranet content |

### Reporting Cadence

| Report | Audience | Frequency |
|---|---|---|
| Simulation results summary | CISO | Monthly |
| Department click rates | Department managers | After each simulation |
| Training completion | HR + CISO | Quarterly |
| Annual program review | Executive leadership | Annually |
| Trend analysis (YoY) | Board risk committee | Annually |

## Measuring Program Effectiveness

### Leading Indicators (Behavior Change)
- Phishing simulation click rate trending downward
- User report rate trending upward
- Time to first report decreasing
- Training completion rates stable at > 95%

### Lagging Indicators (Outcome Reduction)
- Fewer real phishing incidents reaching end users
- Fewer credential compromises from phishing
- Reduced BEC financial loss
- Lower SOC alert volume from email-based threats
