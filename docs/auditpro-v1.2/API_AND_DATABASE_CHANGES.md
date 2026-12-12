# AuditPro v1.2 — API & Database Schema Changes

## 1. SQLite Schema Changes (`auditpro/database.py` & `server.ts`)
### `assessments` Table Extensions
- `asset_criticality TEXT NOT NULL DEFAULT ''` (`''`, `'Critical'`, `'High'`, `'Medium'`, `'Low'`)
- `exposure_context TEXT NOT NULL DEFAULT ''` (`''`, `'Internet-Facing'`, `'Partner API'`, `'Internal'`, `'Isolated Lab'`)

### `findings` Table Extensions & Migration
- Expanded `validation_status` `CHECK` constraint to allow:
  `'New'`, `'Triaged'`, `'Needs Review'`, `'Confirmed'`, `'Assigned'`, `'In Progress'`, `'Remediation Required'`, `'Fixed'`, `'Retest Requested'`, `'Retested'`, `'False Positive'`, `'Accepted Risk'`.
- Added lifecycle & governance columns:
  - `assigned_to TEXT NOT NULL DEFAULT ''`
  - `due_date TEXT NOT NULL DEFAULT ''`
  - `remediation_notes TEXT NOT NULL DEFAULT ''`
  - `retest_requested_by TEXT NOT NULL DEFAULT ''`
  - `retest_requested_at TEXT NOT NULL DEFAULT ''`
  - `retest_result TEXT NOT NULL DEFAULT ''`
  - `verified_by TEXT NOT NULL DEFAULT ''`
  - `verified_at TEXT NOT NULL DEFAULT ''`
  - `risk_acceptance_reason TEXT NOT NULL DEFAULT ''`
  - `risk_accepted_by TEXT NOT NULL DEFAULT ''`
  - `risk_accepted_at TEXT NOT NULL DEFAULT ''`
- **Lossless Migration (`_migrate_schema` / `migrateDatabaseSchema`)**: Detects missing `'Triaged'` in `sqlite_master` DDL for `findings`, safely rebuilds `findings` inside `PRAGMA foreign_keys = OFF` + `BEGIN IMMEDIATE ... COMMIT`, preserves all existing rows and `finding_history` foreign-key links, and restores `PRAGMA foreign_keys = ON`. Verified by `tests/unit/test_v12_migration.py`.

## 2. New & Updated HTTP Endpoints (`server.ts`)
| Method & Path | Auth Role | Purpose |
|---|---|---|
| `GET /api/overview` | Any authenticated | Updated with `openFindings`, `meanOpenCvss`, `remediationRatePct`, and aligned `authorizedAssessments` / `pendingValidation` / `retestPending` |
| `GET /api/search?q=...` | Any authenticated | Cross-workspace search across `assessments`, `findings`, `scan_jobs`, and `evidence_items` |
| `PATCH /api/assessments/:id/context` | `Admin`, `Tester` | Configures `asset_criticality` and `exposure_context` (`400` on invalid enum, `403` for `Viewer`) |
| `PATCH /api/findings/:id` | `Admin`, `Tester` | Enforces Admin-only `Accepted Risk` with >=10-char justification and all 12 lifecycle states |
| `PATCH /api/findings/:id/lifecycle` | `Admin`, `Tester` | Transactional lifecycle transition with owner, SLA due date, remediation notes, retest outcome, and Admin-only risk acceptance |
| `GET /api/v12/risk-intelligence` | Any authenticated | Module 1 prioritized queues, signal availability, CWE correlations, and OWASP exposure |
| `GET /api/v12/compare` | Any authenticated | Module 2 structural assessment comparison (`baseline_id`, `target_id`) |
| `GET /api/v12/lifecycle` | Any authenticated | Module 3 operational queues (overdue, awaiting validation, unassigned, critical without owner) |
| `GET /api/v12/scanners` | Any authenticated | Module 4 `doctor` engine matrix, durations, failures/warnings, and scan ledger |
| `GET /api/v12/analytics` | Any authenticated | Module 5 time-filtered posture (`7d`, `30d`, `90d`, `custom`) and traceable executive brief |
