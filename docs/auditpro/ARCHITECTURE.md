# AuditPro System Architecture

## 1. Architectural Overview

AuditPro uses a **dual-runtime, single-source-of-truth SQLite architecture** designed to operate natively both as a Python CLI toolkit (`secureaudit.py` + `auditpro/`) and as a full-stack web assessment platform (`server.ts` + React frontend) on port `3000`:

```text
┌────────────────────────────────────────────────────────────────────┐
│                    AuditPro React + TypeScript UI                  │
│  Overview · Assessments · Scope · Findings · SAST · DAST · API     │
│  Dependencies · Evidence Vault · Reports · History · Settings/Logs │
└───────────────────────────────┬────────────────────────────────────┘
                                │ REST JSON + Bearer Token Auth (/api/*)
┌───────────────────────────────▼────────────────────────────────────┐
│                 Express API Server (server.ts, :3000)              │
│  · RBAC (Admin / Tester / Viewer) & scrypt auth                    │
│  · Scope & SSRF Enforcement Gateway                                │
│  · Built-in Local Lab Targets (/lab/vulnerable/* & /lab/fixed/*)   │
│  · Report Generator (HTML / PDF 1.4 / JSON) & Evidence Vault       │
└───────────────┬───────────────────────────────────┬────────────────┘
                │ node:sqlite                       │ safe subprocess
┌───────────────▼───────────────┐   ┌───────────────▼────────────────┐
│   Shared SQLite Database      │◄──┤  Python Core & CLI             │
│   (data/auditpro.db)          │   │  (secureaudit.py + auditpro/)  │
│  · assessments, scope_rules   │   │  · Bandit / Semgrep / ZAP      │
│  · findings, finding_history  │   │  · Gitleaks / Trivy / pip-audit│
│  · scan_jobs, evidence_items  │   │  · Built-in AST/Regex SAST     │
│  · api_endpoints, dependencies│   │  · CVSS 4.0 & CWE/OWASP Engine │
│  · reports, audit_logs, users │   │  · Scope & SSRF Validator      │
└───────────────────────────────┘   └────────────────────────────────┘
```

---

## 2. Core Data Entities (`data/auditpro.db`)

- **Users & RBAC:** `users` (`Admin`, `Tester`, `Viewer`) with per-user salted `scrypt` password hashes and `audit_logs` tracking sensitive actions.
- **Assessments & Scope:** `assessments` (status lifecycle + authorization metadata) and `scope_rules` (`domain`, `url`, `ip_cidr`, `exclude`, `allow_active`).
- **Findings & Lifecycle:** `findings` (normalized CVSS 4.0 vector/score, CWE, OWASP mapping, fingerprint deduplication, `validation_status`, `retest_status`) and `finding_history` (immutable audit trail of status/severity adjustments).
- **Scanners & Dependencies:** `scan_jobs` (scanner name, version, mode, execution status, error reporting) and `dependencies` (package inventory & advisory fields).
- **API Security & Evidence:** `api_endpoints` (imported from OpenAPI/Postman) and `evidence_items` (SHA-256 hashed files confined to `evidence/` with sensitive-data redaction).
- **Reports:** `reports` (metadata & SHA-256 hashes of generated HTML, PDF, and JSON artifacts under `reports/generated/`).

---

## 3. Trust Boundaries & Security Controls

1. **Scope Gatekeeper:** Every active/passive scan call passes through `ScopeValidator` before any HTTP request or subprocess execution.
2. **SSRF Defense:** URLs are parsed strictly (`http`/`https` only), userinfo (`@`) and alternate IP representations (hex/octal/decimal) are rejected, and private/loopback/cloud-metadata ranges (`169.254.169.254`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) are blocked unless explicitly authorized for a local training lab (`127.0.0.1`/`localhost`), while cloud metadata endpoints are unconditionally blocked.
3. **Subprocess Safety:** All scanner invocations use argument arrays (`execFile` / `subprocess.run(..., shell=False)`) — never shell interpolation.
4. **Evidence Confinement:** Evidence paths are resolved canonically (`path.resolve` + `path.sep` boundary check) and redacted for secrets/tokens before report rendering.
5. **RBAC Enforcement:** `Viewer` is read-only; `Tester` can execute authorized scans and manage findings/evidence; `Admin` manages users, authorization sign-offs, and system settings.
