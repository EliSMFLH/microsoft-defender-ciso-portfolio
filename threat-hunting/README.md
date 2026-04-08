# Threat Hunting Program

## Program Overview

This threat hunting program provides a structured, hypothesis-driven approach to proactively identifying threats that have evaded existing detection controls. Hunts leverage Microsoft 365 Defender Advanced Hunting and Microsoft Sentinel, with queries written in KQL.

## Hunting Philosophy

- **Hypothesis-driven**: Every hunt starts with a testable hypothesis based on threat intelligence, MITRE ATT&CK gaps, or environmental changes
- **Data-informed**: Hunts are scoped to available telemetry — we hunt where we have visibility
- **Detection-producing**: Every successful hunt produces at least one new automated detection rule
- **Metrics-tracked**: Hunt outcomes are measured and reported to demonstrate program value

## Hunt Cadence

| Activity | Frequency | Duration | Participants |
|---|---|---|---|
| Scheduled hunt sprint | Weekly | 4-hour block | 1-2 senior analysts |
| Threat-intel-triggered hunt | Ad hoc | Varies | Assigned analyst |
| Hunt review and detection creation | Weekly | 1 hour | Hunt team + detection engineering |
| Program metrics review | Monthly | 30 minutes | SOC Lead + CISO |

## Hypothesis Library

The hypothesis library is organized by MITRE ATT&CK tactic. Each hypothesis includes context on why it matters, what data to examine, and expected outcomes.

### Active Hypotheses

| ID | Hypothesis | Tactic | Priority | Status |
|---|---|---|---|---|
| HUNT-001 | Attackers are using living-off-the-land binaries to evade detection | Defense Evasion | High | [Hunt Playbook](hunt-lolbins.md) |
| HUNT-002 | Compromised service principals are being used for persistent cloud access | Persistence | High | [Hunt Playbook](hunt-service-principal-abuse.md) |
| HUNT-003 | Data is being exfiltrated via DNS tunneling or cloud storage uploads | Exfiltration | Medium | [Hunt Playbook](hunt-data-exfiltration.md) |
| HUNT-004 | Attackers are staging in dormant accounts or shared mailboxes | Initial Access | Medium | [Hunt Playbook](hunt-dormant-accounts.md) |

### Hypothesis Generation Sources

1. **MITRE ATT&CK gap analysis**: Techniques not covered by current detection rules
2. **Threat intelligence**: Active campaigns targeting our industry/region
3. **Incident post-mortems**: TTPs observed in past incidents that need broader hunting
4. **Environmental changes**: New applications, acquisitions, infrastructure changes
5. **Red team findings**: Gaps identified during penetration tests or purple team exercises
6. **Peer intelligence**: Shared indicators from ISACs and trusted communities

## Hunt Outcome Classification

| Outcome | Definition | Action |
|---|---|---|
| **True Positive** | Confirmed malicious activity discovered | Escalate to IR, create detection rule |
| **Suspicious** | Activity that warrants further investigation | Assign to analyst for deeper review |
| **Benign Positive** | Expected activity that initially appeared suspicious | Document as tuning guidance |
| **No Findings** | Hypothesis not validated in current data | Document methodology, re-hunt quarterly |

## Program Metrics

| Metric | Target | Measurement |
|---|---|---|
| Hunts conducted per month | >= 4 | Hunt log |
| New detections created from hunts | >= 2/month | Detection rule creation log |
| True positives discovered | Track trend | Hunt outcomes |
| MITRE ATT&CK technique coverage increase | +5% per quarter | ATT&CK Navigator heatmap |
| Mean hunt-to-detection time | < 5 business days | Hunt log timestamps |
