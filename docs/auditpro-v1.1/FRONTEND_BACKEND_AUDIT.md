# AuditPro v1.1 — Frontend & Backend Integration Audit

- **Primary Files Audited:** `src/App.tsx`, `src/api.ts`, `src/utils/cvss4.ts`, `src/components/*.tsx`, `server.ts`

---

## 1. Client-Side Security Posture

- **Token Storage (`src/api.ts`):** Bearer authentication tokens are stored strictly in module-scoped JavaScript memory (`authToken`); zero `localStorage`, `sessionStorage`, or `document.cookie` calls exist for credential persistence.
- **XSS & DOM Sinks:** Verified zero uses of `dangerouslySetInnerHTML`, `eval`, `new Function`, `innerHTML`, `window.alert`, or `window.open` across `src/`. All user-supplied finding titles, descriptions, locations, evidence text, and logs render through React's default text escaping.
- **CORS & Headers:** Backend binds same-origin API + SPA on port 3000 with `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: SAMEORIGIN`, and CSP headers.

---

## 2. UI-to-API Feature Parity & Security Controls Delivered in v1.1

1. **Interactive Finding Creation + CVSS 4.0 Modal (`FindingsView.tsx`, `Cvss4Modal.tsx`, `src/utils/cvss4.ts`):**
   - `+ New Finding` button rendered only for `Admin` and `Tester` roles (`Viewer` sees read-only findings workspace; backend `POST /api/findings` also enforces `['Admin', 'Tester']`).
   - `Calculate CVSS 4.0` launches `<Cvss4Modal />` enabling interactive adjustment of Base (`AV`, `AC`, `AT`, `PR`, `UI`, `VC`, `VI`, `VA`, `SC`, `SI`, `SA`), Threat (`E`), and Environmental (`CR`, `IR`, `AR`, and Modified Base) metrics, live calculation of MacroVector + severity + vector string, quick presets, clipboard copy, and synchronization back to the finding payload.
   - Server validates and authoritatively recomputes the CVSS 4.0 score/severity/MacroVector in `auditpro/cli.py` + `auditpro/core/cvss.py` so client-tampered scores cannot diverge from the submitted CVSS vector.
2. **Evidence Download & Delete (`ApiEvidenceReportsView.tsx`):**
   - Added authenticated Download (`GET /api/evidence/:id/download`) using in-memory `Blob` download without exposing Bearer tokens in URLs, plus RBAC-gated Delete (`DELETE /api/evidence/:id` for `Admin`/`Tester`).
3. **Inline Role Governance & Session Revocation (`AdminLogsView.tsx`):**
   - Admins can update roles (`Admin`, `Tester`, `Viewer`) via `PATCH /api/users/:username/role` (which immediately invalidates all active tokens for that user) or trigger `POST /api/auth/revoke-sessions`.
4. **JSON Fallback & Error Handling (`server.ts`):**
   - Unmatched `/api/*` routes return JSON `404` instead of SPA HTML; malformed request bodies return sanitized JSON `400` without stack leakage.
