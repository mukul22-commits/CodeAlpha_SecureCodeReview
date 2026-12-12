# Module 5 — Executive Security Analytics Specification

## 1. Time-Windowed Posture Engine
`GET /api/v12/analytics` (`server/v12_intelligence.ts::buildExecutiveAnalytics`, `src/components/ExecutiveAnalyticsView.tsx`) filters assessments, findings, and scan jobs strictly by UTC timestamps (`created_at` / `started_at`):
- Supported presets: `7d`, `30d`, `90d`, and `custom` (`?range=custom&start=YYYY-MM-DD&end=YYYY-MM-DD`).

## 2. Executive Posture Metrics
- **Authorization Coverage %**: Percentage of assessments in window authorized (`authorization_status` in `Authorized`/`In Progress`/`Completed` or `authorized_at` populated).
- **Open Exposure**: Count of unclosed findings (`validation_status` not in `{Fixed, Retested, False Positive, Accepted Risk}`), broken down by `Critical` and `High`.
- **Remediation Rate %**: `fixedCount / totalFindings * 100`.
- **Mean Time to Fix (Hours)**: Mean elapsed hours `(verified_at || updated_at) - created_at` across fixed/retested findings (`N/A` when zero fixed findings exist in window).
- **Accepted Risk Count**: Count and ledger of Admin-approved `Accepted Risk` findings with approving actor and justification.
- **Cross-Assessment Recurrence**: Structural `(cwe_id, category)` pairs observed across 2 or more distinct assessments in the window.

## 3. Evidence-Traceable Executive Brief
Every executive summary card (`POSTURE-01`, `EXPOSURE-02`, `RECURRENCE-03`, `SCANS-04`) is generated directly from the filtered SQLite aggregates and explicitly prints exact record IDs, CWE IDs, CVSS scores, and scan job IDs (`evidenceRef`) so leadership claims remain auditable down to individual database rows.
