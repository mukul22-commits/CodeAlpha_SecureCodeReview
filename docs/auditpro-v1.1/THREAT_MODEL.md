# AuditPro v1.1 — Phase 1 Threat Model

- **Scope:** AuditPro Web Platform (`server.ts`, `src/`), Python Security Engine (`secureaudit.py`, `auditpro/`), Shared SQLite Store (`data/auditpro.db`), Evidence Vault (`evidence/`), Report Generator (`reports/generated/`), and Preserved Educational Labs (`lab/`, `/lab/*`).
- **Methodology:** STRIDE threat modeling grounded in concrete code entry points, trust boundaries, and asset criticality.

---

## 1. Critical Assets

| Asset ID | Asset | Confidentiality | Integrity | Availability |
|---|---|---|---|---|
| **A-01** | User credentials (`users.password_hash`), active Bearer tokens, `ADMIN_PASSCODE` | Critical | Critical | High |
| **A-02** | Assessment authorization & scope allowlists (`assessments`, `scope_rules`) | High | Critical | High |
| **A-03** | Vulnerability findings & validation/retest trail (`findings`, `finding_history`) | High | Critical | Medium |
| **A-04** | Evidence artifacts (`evidence/` + `evidence_items.sha256_hash`) | Critical (may hold tokens/PII) | Critical | Medium |
| **A-05** | Generated HTML/PDF/JSON assessment reports (`reports/generated/`) | High | High | Medium |
| **A-06** | Audit logs (`audit_logs`) | Medium | Critical | Medium |
| **A-07** | Host OS & internal network reachable from AuditPro container | Critical | Critical | Critical |

---

## 2. Trust Boundaries & Privilege Levels

1. **TB-1 (Unauthenticated Internet / Preview Client → Express API):** Untrusted HTTP requests, spoofable proxy headers, oversized JSON payloads.
2. **TB-2 (Authenticated Role Separation: Viewer < Tester < Admin):**
   - `Viewer`: Read-only access to assessment data.
   - `Tester`: Create assessments, manage scope rules (passive only), create/triage findings, run authorized scans, upload evidence, generate reports.
   - `Admin`: Bootstrap initial admin, create users, grant `Authorized` assessment status, enable `allow_active` scope rules.
3. **TB-3 (Express Backend → Python CLI / Host Subprocesses):** Crossing from HTTP JSON inputs into `execFile('python3', ...)` and filesystem paths.
4. **TB-4 (Python Engine → Scoped Network Targets / Passive DAST):** Outbound HTTP requests to external or local-lab targets (`zap.py`).
5. **TB-5 (Untrusted Imports & Uploads → Parsers / Storage / Reports):** OpenAPI/Postman JSON specs, Bandit/Semgrep/Gitleaks/Trivy JSON outputs, uploaded evidence files, and HTML/PDF report renderers.

---

## 3. Threat Actors & Prioritized Abuse Cases (STRIDE)

| Threat ID | Actor | STRIDE | Attack Vector & Abuse Case | Risk (Impact / Likelihood) | Existing Control & Gap |
|---|---|---|---|---|---|
| **TM-01** | Unauthenticated User / Attacker | **Elevation of Privilege** | Race two concurrent `POST /api/auth/setup-admin` requests during first-run setup to mint two Admin accounts. | **High** (High / Medium) | Check-then-insert is non-atomic without `BEGIN IMMEDIATE` transaction. |
| **TM-02** | Unauthenticated Attacker | **Spoofing / Brute Force** | Rotate spoofed `X-Forwarded-For` headers against `POST /api/auth/login` to bypass IP rate limiting. | **High** (Medium / High) | `getClientIp` reads raw `X-Forwarded-For` before Express `req.ip` and lacks username-keyed throttling. |
| **TM-03** | Malicious Tester / Compromised Account | **Tampering / RCE** | Supply crafted inputs to `POST /api/findings/import-bandit-baseline` or subprocess wrappers; execute unintended code or crash CLI. | **High** (High / Low-Med) | `import-bandit-baseline` interpolates JSON into `python3 -c` string instead of parameterized CLI args. |
| **TM-04** | Compromised Tester / Malicious Target | **SSRF / Scope Bypass** | Supply `http://example.com.attacker.com`, `http://0x7f.0.0.1`, `http://[::ffff:169.254.169.254]/`, DNS rebinding, or proxy-env hijack to hit cloud metadata or internal services. | **Critical** (High / Medium) | Prefix URL matching (`startswith`), `all()` octet check, missing IPv4-mapped IPv6 unwrapping, proxy env vars enabled. |
| **TM-05** | Malicious Tester / Compromised Upload | **Tampering / Traversal** | Upload `.png`/`.jpg` polyglot or spoofed content, exploit leading-dot filename, or symlink `stored_path` inside `evidence/`. | **High** (High / Low-Med) | Extension allowlist exists, but magic-byte verification, symlink checks (`lstat`), and path re-verification on `/verify` are missing. |
| **TM-06** | Malicious Assessment Target / Scanner Output | **XSS / DoS** | Return malicious `<script>` payloads in HTTP headers/locations or huge 100MB scanner JSON to exhaust memory or inject into HTML/PDF reports. | **Medium** (Medium / Medium) | React auto-escapes JSX and `html_report.py` calls `html.escape`, but scanner stdout/HTTP response sizes need strict caps and PDF/HTML inputs need length/control-char bounds. |
| **TM-07** | Malicious OpenAPI / Postman Spec | **DoS / Prototype / ReDoS** | Upload deeply nested Postman folders (`walkPostman` infinite/deep recursion) or oversized spec JSON to hang Node event loop. | **Medium** (Medium / Medium) | `walkPostman` has no recursion depth or endpoint count limit. |
| **TM-08** | Insider / Authenticated Viewer | **Information Disclosure** | Viewer reads `GET /api/audit-logs` containing client IP addresses and internal operational details, or triggers unhandled SQLite FK errors leaking schema info. | **Medium** (Low-Med / High) | `GET /api/audit-logs` allows `Viewer`; unhandled sync exceptions leak error details in dev. |
| **TM-09** | Insider / Malicious Admin | **Repudiation / CVSS Manipulation** | Manually assign arbitrary CVSS scores detached from CVSS 4.0 vector, or modify findings without vector/rationale consistency. | **Medium** (Medium / Medium) | Backend currently uses heuristic scoring rather than FIRST CVSS v4.0 spec and lacks interactive manual finding creation with vector validation. |

---

## 4. Residual Risk Principles
- Automated secret redaction is best-effort pattern matching and cannot guarantee 100% detection of custom proprietary secret formats.
- Single-instance SQLite (`data/auditpro.db`) provides atomic local transactions (`BEGIN IMMEDIATE`) but relies on filesystem permissions and host integrity for tamper resistance of `audit_logs`.
- In-memory Bearer tokens intentionally clear on server restart (fail-closed behavior).
