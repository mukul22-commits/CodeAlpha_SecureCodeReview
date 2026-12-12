# AuditPro v1.1 — Express API Security Audit

- **Primary Files Audited:** `server.ts`, `auditpro/cli.py`, `src/api.ts`

---

## 1. Subprocess & Command Execution Boundary

### V11-01: Removal of Dynamic `python3 -c` Code Interpolation (High → Fixed)
- **Defect:** `POST /api/findings/import-bandit-baseline` dynamically built a Python `-c` string interpolating `assessmentId` into inline script code.
- **Fix:** Added a dedicated, strictly parameterized CLI subcommand `python3 secureaudit.py findings import-bandit --assessment-id <id> --file reports/bandit_vulnerable_baseline.json` in `auditpro/cli.py` and updated `server.ts` to invoke it via `execFile('python3', [...], { shell: false, timeout: 120_000 })`.
- **Verification:** Confirmed `server.ts` has zero `python3 -c`, `shell: true`, `exec()`, or `execSync()` calls; verified parameterized import via `tests/integration/test_node_security.mjs` Test 4 (`imported === 13`).

---

## 2. Input Validation, Error Handling & DoS Controls

### Pre-Insert Referential Checks (`404` vs `500`)
- Added `assessmentExists(id)` checks before inserting into `scope_rules`, `api_endpoints`, `findings`, and `evidence_items` across:
  - `POST /api/scope/:assessmentId/rules`
  - `POST /api/api-security/import`
  - `POST /api/evidence`
  - `POST /api/findings` (CLI and backend both enforce assessment existence)
- Unknown assessment IDs cleanly return HTTP `404` instead of throwing unhandled SQLite `FOREIGN KEY constraint failed` 500 errors.

### Target URL & Import Depth Hardening
- **`POST /api/assessments`**: Rejects malformed URLs or non-`http`/`https` schemes cleanly with `400` before persisting.
- **`POST /api/api-security/import`**: Enforces Postman collection recursion cap (`MAX_POSTMAN_DEPTH = 20`) and maximum imported endpoint cap (`MAX_IMPORT_ENDPOINTS = 500`) to prevent stack overflow or memory exhaustion on adversarial collections.
- **Body Limits**: JSON bodies bounded to `7mb` (supporting base64 screenshots up to 5 MB) with explicit malformed-JSON error interception.

### Global Error Handler & `/api/*` Fallback
- Added JSON `404` middleware for unmatched `/api/*` paths so API clients never receive SPA HTML fallback pages on missing API routes.
- Added centralized Express 4-argument error middleware handling malformed `SyntaxError` / `entity.parse.failed` (`400 Bad Request`) and unexpected exceptions (`500 Internal Server Error`) without leaking stack traces, filesystem paths, or `node_modules` internals.

### Audit Log Privacy & Security Headers
- `GET /api/audit-logs` replaces `ip_address` with `"[MASKED]"` for callers with role `Viewer`.
- Response headers set globally: `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`, `X-Frame-Options: SAMEORIGIN`, and strict CSP permitting self scripts/styles/images while confining framing to `'self'`.
