# Alert Tuning Process

## Purpose

This document defines the process for tuning detection rules to reduce false positives, improve alert quality, and ensure SOC analysts spend time on actionable incidents rather than noise.

## Tuning Principles

1. **Data-driven**: Tuning decisions based on metrics, not gut feeling
2. **Documented**: Every exclusion and threshold change is tracked
3. **Reviewed**: Tuning changes reviewed weekly to prevent detection gaps
4. **Reversible**: All changes can be rolled back if true positives are missed

## Tuning Triggers

| Trigger | Action |
|---|---|
| False positive rate > 30% for a rule | Mandatory tuning review |
| Same entity generating > 5 FP alerts/week | Entity-level exclusion review |
| New application/tool deployed | Proactive tuning before rollout |
| SOC analyst feedback | Add to tuning backlog |
| Post-incident review finding | Priority tuning |

## Tuning Workflow

```
┌─────────────────┐
│ Alert flagged    │
│ as false positive│
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│ Validate FP      │
│ (is it truly     │
│  benign?)        │
└────────┬────────┘
         │
    ┌────┴────┐
   Yes       No
    │         │
    ▼         ▼
┌─────────┐  Keep alert,
│ Classify │  improve
│ root     │  context
│ cause    │
└────┬────┘
     │
     ▼
┌───────────────────────────┐
│ Choose tuning method:      │
│ 1. Entity exclusion        │
│ 2. Threshold adjustment    │
│ 3. Query refinement        │
│ 4. Suppress (last resort)  │
└───────────┬───────────────┘
            │
            ▼
┌───────────────────────────┐
│ Implement change in        │
│ staging/audit mode first   │
│ (7-day validation)         │
└───────────┬───────────────┘
            │
            ▼
┌───────────────────────────┐
│ Promote to production      │
│ Document in tuning log     │
└───────────────────────────┘
```

## Tuning Methods

### 1. Entity Exclusion

Add specific entities (users, devices, IPs, processes) to rule exclusions.

**When to use**: Known-good activity from a specific source that repeatedly triggers.

**Example**:
```kql
// Before tuning: Alerts on all PowerShell remoting
DeviceProcessEvents
| where FileName =~ "wsmprovhost.exe"

// After tuning: Exclude known admin jump servers
DeviceProcessEvents
| where FileName =~ "wsmprovhost.exe"
| where DeviceName !in~ ("JUMPSERVER01", "JUMPSERVER02", "SCCMSERVER01")
```

**Risks**: Over-exclusion creates blind spots. Limit exclusions to specific entities, not broad categories.

### 2. Threshold Adjustment

Modify count-based thresholds to reduce noise while maintaining detection of true attacks.

**When to use**: Rule triggers on low-volume benign activity that's below attack thresholds.

**Example**:
```kql
// Before: Alerts on any brute force attempt (3+ failures)
| where FailureCount > 3

// After: Adjusted to match actual attack patterns
| where FailureCount > 15  // Attacks typically have 20+ attempts
```

**Risks**: Raising thresholds too high may miss low-and-slow attacks.

### 3. Query Refinement

Improve the KQL logic to more precisely target malicious behavior.

**When to use**: Rule logic is too broad and catches legitimate activity.

**Example**:
```kql
// Before: All scheduled task creation
DeviceProcessEvents
| where FileName =~ "schtasks.exe" and ProcessCommandLine has "/create"

// After: Only tasks with suspicious characteristics
DeviceProcessEvents
| where FileName =~ "schtasks.exe" and ProcessCommandLine has "/create"
| where ProcessCommandLine has_any ("powershell", "cmd", "http", "\\Temp\\")
| where InitiatingProcessFileName !in~ ("intune_sidecar.exe", "ccmexec.exe")
```

### 4. Suppression (Last Resort)

Suppress specific alert instances without modifying the detection rule.

**When to use**: Only when other methods aren't feasible and the alert pattern is well-understood.

**Requirements**: Suppression must have an expiration date and a review owner.

## Tuning Log Template

| Date | Rule Name | Tuning Type | Change Description | Justification | Validated By | Expiration |
|---|---|---|---|---|---|---|
| YYYY-MM-DD | [Rule name] | Exclusion/Threshold/Query/Suppress | What was changed | Why it was changed | Analyst name | YYYY-MM-DD or Permanent |

## Weekly Tuning Review

Every week, the detection engineering team reviews:

1. **Top 10 noisiest rules** (by false positive count)
2. **New tuning requests** from SOC analysts
3. **Expiring suppressions** that need renewal or permanent fix
4. **Detection coverage gaps** identified by hunting or incidents
5. **Rule health metrics**: execution time, data freshness, error rate

## Tuning Metrics

| Metric | Target | Measurement |
|---|---|---|
| Overall false positive rate | < 30% | Classified incidents / total incidents |
| Rules with > 50% FP rate | 0 | Per-rule classification analysis |
| Tuning backlog age | < 14 days | Oldest unresolved tuning request |
| Exclusion count per rule | < 10 | Review rules with excessive exclusions |
| Suppression count | Trending to 0 | Suppressions should be converted to permanent fixes |

## Tuning Governance

- **Tier 1/2 analysts** can request tuning but cannot modify production rules
- **Tier 3 / Detection Engineers** implement and validate tuning changes
- **SOC Lead** approves permanent exclusions and threshold changes
- **All changes** tracked in tuning log and reviewed weekly
- **Audit trail**: All rule modifications logged in Sentinel analytics rule history
