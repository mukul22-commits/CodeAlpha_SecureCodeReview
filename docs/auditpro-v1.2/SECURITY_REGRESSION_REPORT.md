# AuditPro v1.2 — Security Regression Report

## 1. Protected Baseline Verification
Every v1.1 security control was re-verified after all v1.2 backend and frontend changes:

| Control Domain | Verification Method | Result |
|---|---|---|
| **Authentication & Bootstrap Race** | `tests/integration/test_node_security.mjs` (5 concurrent `POST /api/auth/setup-admin` requests) | Passed (`1` HTTP `201`, `4` HTTP `409`) |
| **Unauthenticated Gate** | Unauthenticated GET across v1.1 (`/api/assessments`, `/api/findings`, `/api/evidence`, `/api/audit-logs`, `/api/users`) & all v1.2 routes (`/api/search`, `/api/v12/*`) | Passed (`401` on all routes) |
| **RBAC & Risk Acceptance Gate** | `Viewer` blocked (`403`) on `/context` and `/lifecycle`; `Tester` blocked (`403`) on `Accepted Risk` & `/authorize`; `Admin` enforces >=10 char justification | Passed |
| **Session Revocation & Rate Limit** | Role change revokes active tokens immediately (`401`); spoofed `X-Forwarded-For` headers do not bypass login `429` throttling | Passed |
| **Authoritative FIRST CVSS 4.0** | `tests/unit/test_cvss_cwe.py` + `POST /api/findings` server CLI validation | Passed |
| **SSRF & Scope Protection** | `tests/unit/test_scope_ssrf.py` (hex/octal/IPv6-mapped IP blocks, domain confusion, HTTP redirects disabled) | Passed |
| **Evidence Vault & Secret Redaction** | `tests/integration/test_evidence_reports.py` + Node integration test (SHA-256 verification, symlink rejection, path confinement, Bearer/JWT/Basic/cookie redaction) | Passed |
| **Supply Chain Audit** | `bun audit` across `212` npm packages | Passed (`0` vulnerabilities) |

## 2. New v1.2 Input Validation & Injection Controls
- All new SQLite queries in `server/v12_intelligence.ts` and `/api/search` use parameterized prepared statements (`db.prepare(...).all(...)`) — zero dynamic SQL concatenation from user input.
- `PATCH /api/assessments/:id/context` validates enum values strictly against server allowlists.
- `PATCH /api/findings/:id/lifecycle` enforces date format regex (`/^\d{4}-\d{2}-\d{2}$/`), registered user lookup for `assigned_to`, length bounds on notes, and atomic `BEGIN IMMEDIATE ... COMMIT` transactions.
- No external CDN/script/font hosts added (`NODE_ENV=production` strict CSP `default-src 'self'; script-src 'self'` remains intact).
