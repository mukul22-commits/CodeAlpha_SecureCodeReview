# AuditPro v1.1 — Authentication, Session & RBAC Audit

- **Primary Files Audited:** `server.ts`, `src/api.ts`, `src/components/AuthGate.tsx`, `src/components/AdminLogsView.tsx`, `auditpro/database.py`

---

## 1. Findings & Remediations

### V11-02: Non-Atomic First-Run Admin Bootstrap Race Condition (High → Fixed)
- **Vulnerability:** In v1.0, `POST /api/auth/setup-admin` checked `SELECT COUNT(*) FROM users` and subsequently executed `INSERT INTO users`, creating a race window where concurrent requests on an uninitialized instance could both observe `count === 0` and create multiple `Admin` accounts.
- **Remediation (`server.ts`):**
  - Wrapped bootstrap validation and insertion in an exclusive SQLite `BEGIN IMMEDIATE` transaction (`COMMIT` on success, `ROLLBACK` on any failure).
  - Applied a per-IP sliding rate limiter (`setup_admin:<ip>`) and strict username/password validation (minimum 12-character password, uppercase/lowercase/digit checks).
- **Regression Proof:** `tests/integration/test_node_security.mjs` Test 2 dispatches 5 concurrent `POST /api/auth/setup-admin` requests against a fresh server and asserts strictly one `201` winner and four `409 Conflict` rejections.

### V11-03: `X-Forwarded-For` Spoofing Bypassing Login Brute-Force Rate Limit (High → Fixed)
- **Vulnerability:** In v1.0, `getClientIp(req)` read the client-controlled `X-Forwarded-For` header directly, allowing an attacker to bypass the login rate limiter indefinitely by rotating `X-Forwarded-For` per request. Additionally, throttling was keyed solely by IP.
- **Remediation (`server.ts`):**
  - Configured Express `app.set('trust proxy', process.env.AUDITPRO_TRUST_PROXY === 'loopback' ? 'loopback' : false)` so raw `X-Forwarded-For` headers are ignored unless an operator explicitly enables trusted loopback proxying.
  - Replaced manual header parsing with `req.ip || req.socket.remoteAddress || '127.0.0.1'`.
  - Implemented dual sliding-window throttling on `POST /api/auth/login` keying both `login_ip:<ip>` (10 attempts / 300s) and `login_user:<username>` (8 attempts / 300s).
- **Regression Proof:** `tests/integration/test_node_security.mjs` Test 5 sends login failures with rotating `X-Forwarded-For: 203.0.113.x` headers and verifies HTTP `429 Too Many Requests` triggers deterministically.

---

## 2. Password Hashing, Session Lifecycle & RBAC Matrix

### Password Storage
- Passwords use per-user 16-byte random salts (`crypto.randomBytes(16).toString('hex')`) and `crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 })` encoded as `scrypt$16384$8$1$<salt>$<hex>` (with backwards verification support for legacy `salt:hash` format), compared in constant time via `crypto.timingSafeEqual`.

### Session Handling & Revocation
- Tokens are 256-bit cryptographically random opaque hex tokens (`crypto.randomBytes(32).toString('hex')`) held in an in-memory `Map` (`activeSessions`) with `8h` TTL and fail-closed restart behavior.
- Frontend (`src/api.ts`) stores the token strictly in JS memory (`let authToken: string | null = null`) and does not persist credentials to `localStorage`, `sessionStorage`, or non-HttpOnly cookies.
- Added explicit session revocation (`revokeUserSessions(username)`), `POST /api/auth/revoke-sessions` (`Admin` for any user or self-revocation), and automatic immediate session invalidation when an Admin changes a user's role (`PATCH /api/users/:username/role`).
- Protected the last remaining `Admin` account from demotion to prevent administrative lockout.

### RBAC Enforcement Summary
| Capability | Viewer | Tester | Admin |
|---|---|---|---|
| Read assessments, scope, findings, scans, evidence, reports | Allowed | Allowed | Allowed |
| View `GET /api/audit-logs` | Allowed (IP `[MASKED]`) | Allowed | Allowed |
| Create assessments, scope rules, findings, evidence, reports, scans | `403` | Allowed | Allowed |
| Authorize assessment (`POST /api/assessments/:id/authorize`) | `403` | `403` | Allowed |
| Enable `allow_active` scope rules | `403` | `403` | Allowed |
| User provisioning, role updates, session revocation | `403` | `403` | Allowed |
