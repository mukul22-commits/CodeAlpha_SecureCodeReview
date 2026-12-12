# AuditPro Security Model

## 1. Threat Model & Trust Boundaries

1. **Authentication & RBAC:**
   - Passwords are hashed using `crypto.scryptSync` with 16-byte random per-user salts and verified in constant time via `crypto.timingSafeEqual`.
   - Sessions use random 256-bit `Bearer` tokens held strictly in client memory (never `localStorage` or `sessionStorage`) and validated server-side with 8-hour expiration.
   - Roles enforced server-side on every API route:
     - **Viewer:** Read-only access to Overview, Assessments, Scope, Findings, History, Reports, Audit Logs.
     - **Tester:** Can run authorized scans, update findings, import API specs, upload evidence, and generate reports.
     - **Admin:** Exclusive authority to grant `Authorized` assessment status, approve active scanning (`allow_active`), and manage user accounts.
2. **Authorization & Scope Enforcement:**
   - All active/passive target scans pass through `auditpro/core/scope.py:validate_target_in_scope()`.
   - Blocks non-`http/https` schemes, `userinfo@` host confusion, alternate IP encodings (hex/octal/decimal), expired scopes, excluded paths, and unapproved active scans.
   - Unconditionally blocks cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`, `169.254.0.0/16`).
   - Private/loopback addresses are blocked unless explicitly allowlisted for an authorized local training lab.
   - Passive HTTP inspector disables automatic HTTP redirects (`_NoRedirectHandler`) to block redirect-based scope bypasses.
3. **Subprocess & Path Confinement:**
   - All external tools and Python CLI invocations use `execFile` / `subprocess.run(..., shell=False)` with explicit argument lists.
   - Evidence uploads and report downloads enforce canonical `path.resolve` + base-directory `path.sep` checks, filename sanitization, 5 MB size limits, and file extension allowlists.
4. **Data Protection & Redaction:**
   - Sensitive tokens (`Authorization: Bearer`, `Cookie`, `Set-Cookie`, API keys, passwords, emails) are automatically masked before evidence previews or HTML/PDF/JSON report generation.
   - All security-relevant mutations are recorded in `audit_logs` and `finding_history`.
