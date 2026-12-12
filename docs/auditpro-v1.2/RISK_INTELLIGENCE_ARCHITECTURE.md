# Module 1 — Risk Intelligence Center Architecture

## 1. Design Principles
The Risk Intelligence Center (`server/v12_intelligence.ts::buildRiskIntelligence`, `src/components/RiskIntelligenceView.tsx`) provides deterministic, explainable vulnerability prioritization using **strictly verifiable SQLite signals**. Unconfigured context fields and absent external intelligence feeds are surfaced explicitly as **Unavailable** — never guessed or synthesized.

## 2. Prioritization Scoring Model (0–100 Scale)
Open findings (excluding `Fixed`, `Retested`, `False Positive`, `Accepted Risk`) receive an additive score capped at `100.0`:

| Signal | Source | Max Weight | Computation Rule |
|---|---|---|---|
| **FIRST CVSS 4.0 Score** | `findings.cvss_score` | `55.0` | `(cvss_score / 10) * 55` (suppressed to `0` when closed) |
| **Lifecycle Urgency** | `findings.validation_status` | `20.0` | `+20` for active remediation (`Confirmed`, `Remediation Required`, `Assigned`, `In Progress`, `Retest Requested`); `+15` for pending validation (`New`, `Needs Review`, `Triaged`) |
| **Asset Criticality** | `assessments.asset_criticality` | `15.0` | `Critical: +15`, `High: +11`, `Medium: +7`, `Low: +3`, Unconfigured (`''`): `0` (shown as `Unavailable`) |
| **Exposure Context** | `assessments.exposure_context` | `10.0` | `Internet-Facing: +10`, `Partner API: +7`, `Internal: +4`, `Isolated Lab: +1`, Unconfigured (`''`): `0` (shown as `Unavailable`) |

### Priority Tiers
- **P1 - Critical Action**: Open and (`priority_score >= 65` or `severity === 'Critical'`)
- **P2 - High Priority**: Open and (`priority_score >= 45` or `severity === 'High'`)
- **P3 - Scheduled**: Open and (`priority_score >= 25` or `severity === 'Medium'`)
- **P4 - Monitored**: Open and `priority_score < 25`
- **Closed / Mitigated**: `validation_status` in `{Fixed, Retested, False Positive, Accepted Risk}` (`priority_score = 0`)

## 3. Signal Availability Transparency
Every response from `GET /api/v12/risk-intelligence` includes `signalAvailability` detailing:
- **Active Signals**: FIRST CVSS 4.0 Vector & Score, Finding Lifecycle & Validation State, plus configured `Asset Criticality` / `Exposure Context` and SQLite `dependencies` CVE inventory when present.
- **Explicitly Unavailable Signals**: `EPSS Score`, `CISA KEV Catalog`, `Public Exploit Intelligence` (`available: false` in offline container environment).

## 4. CWE Correlation & OWASP Mapping
- Aggregates findings by `cwe_id` across assessments (`openCount`, `count`, `maxCvss`, `assessmentsAffected`, `findingIds`) and `owasp_id` to highlight systemic weakness patterns.
- Every prioritized finding includes `signals[]` and `priority_explanation` explaining the exact points contributed by each available signal.
