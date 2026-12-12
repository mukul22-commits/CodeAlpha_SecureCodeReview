# AuditPro v1.1 — Phase 0 Repository Baseline Report

- **Assessment Date:** 2026-12-12
- **Milestone:** AuditPro v1.0 Baseline → AuditPro v1.1 Security Audit & Hardening
- **Runtime Observed:** Linux (`Linux-4.19.0-gvisor-x86_64-with-glibc2.36`), Node.js `v22.23.5` (`node:sqlite`), npm `10.9.9`, Python `3.11.2` (stdlib only; `pip` unavailable).

---

## 1. Repository Architecture & Entry Points

### Backend Entry Points
- **`server.ts`** (1,309 lines): Express 5 server listening on `0.0.0.0:3000`. Initializes shared SQLite database (`data/auditpro.db` via `node:sqlite` `DatabaseSync`), seeds `ASM-LAB-VULN` and `ASM-LAB-FIXED` on first boot, serves REST API `/api/*`, hosts isolated educational lab endpoints `/lab/vulnerable` and `/lab/fixed`, and mounts Vite dev middleware (`NODE_ENV !== 'production'`) or static `dist/` (`NODE_ENV === 'production'`).
- **`secureaudit.py`** + **`auditpro/cli.py`**: Unified Python CLI (`doctor`, `validate-scope`, `sast`, `dependencies`, `scan`, `findings list`, `report`).

### Frontend Entry Points
- **`index.html`**, **`src/main.tsx`**, **`src/App.tsx`**: React 19 + TypeScript + Vite + Tailwind CSS v4 dark console with 13 operational views (`AuthGate.tsx`, `OverviewView.tsx`, `AssessmentsScopeView.tsx`, `FindingsView.tsx`, `ScannersView.tsx`, `ApiEvidenceReportsView.tsx`, `AdminLogsView.tsx`).
- **`src/api.ts`**: In-memory `Bearer` token HTTP client (no `localStorage`/`sessionStorage`).

### Database Schema & Migrations
- Defined identically in **`auditpro/database.py`** (`SCHEMA_SQL`) and **`server.ts`** (`db.exec(...)`):
  - `users`, `assessments`, `scope_rules`, `scan_jobs`, `findings`, `finding_history`, `evidence_items`, `api_endpoints`, `dependencies`, `reports`, `audit_logs`.
  - Foreign keys enabled (`PRAGMA foreign_keys = ON`) with `ON DELETE CASCADE` on assessment-scoped tables.

### Authentication & Authorization Middleware
- `requireAuth(allowedRoles?)` in `server.ts:394-411` verifies `Authorization: Bearer <token>` against `activeSessions` in-memory `Map` and checks expiration (`8h`) and `allowedRoles` (`Admin`, `Tester`, `Viewer`).
- Passwords hashed with `crypto.scryptSync(password, salt, 64)` and verified via `crypto.timingSafeEqual`.
- First-run Admin bootstrap via `POST /api/auth/setup-admin` (or `ADMIN_PASSCODE` env var).

### Complete Express API Route Inventory (Baseline)
1. `GET /api/auth/status` (Public)
2. `POST /api/auth/setup-admin` (Public, first-run only)
3. `POST /api/auth/login` (Public, IP rate-limited)
4. `POST /api/auth/logout` (Authenticated)
5. `GET /api/users`, `POST /api/users` (`Admin`)
6. `GET /api/overview` (Authenticated)
7. `GET /api/assessments` (Authenticated), `POST /api/assessments` (`Admin`, `Tester`), `POST /api/assessments/:id/authorize` (`Admin`), `PATCH /api/assessments/:id` (`Admin`, `Tester`)
8. `GET /api/scope/:assessmentId` (Authenticated), `POST /api/scope/:assessmentId/rules` (`Admin`, `Tester`), `DELETE /api/scope/rules/:ruleId` (`Admin`, `Tester`), `POST /api/scope/validate` (Authenticated)
9. `GET /api/findings`, `GET /api/findings/:id` (Authenticated), `PATCH /api/findings/:id` (`Admin`, `Tester`), `POST /api/findings/import-bandit-baseline` (`Admin`, `Tester`) — *Note: manual `POST /api/findings` with CVSS 4.0 modal not yet implemented in baseline.*
10. `GET /api/scanners/doctor`, `GET /api/scans`, `GET /api/dependencies` (Authenticated), `POST /api/scanners/sast`, `POST /api/scanners/dast`, `POST /api/scanners/dependencies` (`Admin`, `Tester`)
11. `GET /api/api-security` (Authenticated), `POST /api/api-security/import`, `PATCH /api/api-security/:id` (`Admin`, `Tester`)
12. `GET /api/evidence`, `GET /api/evidence/:id/verify` (Authenticated), `POST /api/evidence` (`Admin`, `Tester`)
13. `GET /api/reports`, `GET /api/reports/:id/download` (Authenticated), `POST /api/reports/generate` (`Admin`, `Tester`)
14. `GET /api/audit-logs` (Authenticated)
15. `GET /lab/vulnerable`, `GET /lab/fixed` (Public isolated localhost educational demo targets)

### File Handlers, Subprocess Execution, External Network Requests & Secrets
- **File Uploads/Downloads**: `POST /api/evidence` + `auditpro/evidence/storage.py` (5 MB max, extension allowlist, `path.resolve` prefix check, SHA-256 hash); `GET /api/reports/:id/download` (`REPORTS_ROOT` prefix check).
- **Subprocess Calls**: `server.ts` `execFile('python3', ...)` (`runPythonCli`, plus one `python3 -c` snippet in `import-bandit-baseline`); `auditpro/scanners/*.py` `subprocess.run(..., shell=False)` with `timeout`.
- **External Network Requests**: Only `auditpro/scanners/zap.py:passive_http_scan` (`urllib.request.build_opener(_NoRedirectHandler())`) after `validate_target_in_scope()`.
- **Secrets / Env Vars**: `.env.example` declares `PORT`, `NODE_ENV`, `AUDITPRO_DB_PATH`, `AUDITPRO_EVIDENCE_DIR`, `AUDITPRO_REPORTS_DIR`, `ZAP_API_URL`, `ADMIN_PASSCODE`. No hardcoded secrets in AuditPro application code (`lab/vulnerable_app.py` retains intentional educational dummy strings).

---

## 2. Baseline Verification Results (Pre-Remediation)

| Check | Command | Observed Result |
|---|---|---|
| Python Compilation | `python3 -m compileall -q auditpro lab secureaudit.py tests` | **Passed** (exit 0) |
| Python Unit & Integration Suite | `python3 -m unittest discover -s tests -v` | **14 / 14 passed** in `0.350s` |
| TypeScript Check | `npm run lint` (`tsc --noEmit`) | **Passed** (0 errors) |
| Vite Production Build | `npm run build` | **Passed** (`dist/` built in `603ms`, 2222 modules) |
| Dependency Audit | `bun audit` | **Passed** (211 packages checked, 0 vulnerabilities) |
| Scanner Availability | `python3 secureaudit.py doctor` | `python3`, `node`, `npm` installed; `bandit`, `semgrep`, `pip-audit`, `gitleaks`, `trivy`, `checkov`, `zaproxy` **not installed** (`unavailable`) |

---

## 3. Initial Candidate Security Findings Flagged for Audit & Remediation

These potential/confirmed defects were observed during Phase 0 inspection and are queued for detailed verification, exploitation tracing, remediation, and regression testing in Phases 2–11:

1. **V11-01 (High)**: `server.ts:865-892` (`POST /api/findings/import-bandit-baseline`) dynamically constructs a Python `-c` script string interpolating `assessmentId` instead of invoking a parameterized CLI subcommand.
2. **V11-02 (High)**: `server.ts:457-494` (`POST /api/auth/setup-admin`) performs a non-atomic check-then-insert for initial Administrator bootstrap, creating a concurrent race condition window where two simultaneous requests could claim multiple Admin accounts.
3. **V11-03 (High)**: `server.ts:384-388` (`getClientIp`) trusts client-supplied `X-Forwarded-For` header directly for login brute-force rate limiting, allowing trivial rate-limit bypass by rotating spoofed `X-Forwarded-For` headers.
4. **V11-04 (High)**: `auditpro/core/scope.py:68, 167, 177, 196` contains multiple SSRF/scope bypass gaps:
   - `url` rule prefix matching (`normalized_target.startswith(pat.lower())`) allows `http://example.com.attacker.com` to match `http://example.com`.
   - Alternate IPv4 octet check uses `all(...)` instead of `any(...)`, failing to block mixed forms like `http://0x7f.0.0.1` or `http://127.0.0.01`.
   - IPv4-mapped IPv6 addresses (`::ffff:169.254.169.254`, `::ffff:127.0.0.1`), `0.0.0.0`/`::`, link-local `fe80::/10`, and trailing-dot FQDNs (`169.254.169.254.`) are not unwrapped/blocked consistently.
   - `zap.py:45` uses `urllib.request.build_opener(_NoRedirectHandler())` without `ProxyHandler({})` (honoring proxy env vars) and without DNS-pinning / post-resolution IP enforcement or response body size caps.
5. **V11-05 (High)**: `server.ts` & `auditpro/evidence/storage.py`: Evidence verification (`GET /api/evidence/:id/verify`) and retrieval do not re-verify path confinement + non-symlink status (`lstatSync` / `is_symlink()`) on `stored_path`; `server.ts` lacks leading-dot sanitization on `safeFilename`; binary image magic-byte validation is missing for `.png`/`.jpg`/`.jpeg` in Python storage.
6. **V11-06 (Medium)**: `server.ts` lacks a global Express error handler and pre-insert `assessment_id` existence checks on several routes (`/api/scope/:assessmentId/rules`, `/api/api-security/import`, `/api/evidence`), causing SQLite FK constraint failures to return unhandled 500 responses; `GET /api/audit-logs` exposes client IP metadata to `Viewer` accounts; `POST /api/assessments` lacks URL scheme/host syntax validation.
7. **V11-07 (Medium)**: `auditpro/core/cvss.py` uses a custom heuristic weighted formula rather than the official FIRST CVSS v4.0 MacroVector / EQ1–EQ6 lookup specification, and `FindingsView.tsx` / `server.ts` lack manual finding creation with an interactive CVSS 4.0 score calculation modal.
8. **V11-08 (Medium)**: `auditpro/scanners/*.py` lack strict output byte caps, defensive type checks on untrusted scanner JSON fields, and workspace path sanitization on `assessment_id` in raw evidence artifact paths.
9. **V11-09 (Low/Medium)**: `.github/workflows/security.yml` and `dependency-review.yml` invoke `bandit`/`semgrep`/`trivy` without pinned versions or explicit distinction between required checks and optional scanners.

---

## 4. Preserved Assets & Unavailable Tools
- **Preserved**: `lab/vulnerable_app.py`, `lab/fixed_app.py`, `/lab/vulnerable`, `/lab/fixed`, `reports/bandit_*`, `reports/FINAL_VERIFICATION.md`, `reports/SECURITY_REVIEW.md`, `SECURITY_AUDIT.md`, `docs/Project_Report.md`, `screenshots/*`, `files/readme.txt`.
- **Unavailable External Binaries**: `bandit`, `semgrep`, `pip-audit`, `gitleaks`, `trivy`, `checkov`, `zaproxy`. Absence is honestly reported and must not be disguised as clean scan results.
