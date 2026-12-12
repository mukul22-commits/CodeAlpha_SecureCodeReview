# AuditPro Implementation Plan

- **Project:** AuditPro — Web Application Security Assessment & Penetration Testing Platform
- **Branch:** `feature/auditpro-v1`
- **Target Environment:** AI Studio (Node.js 22 + Python 3.11 stdlib) & Portable Python 3.12+ (Windows 11 / Kali Linux)

---

## Priority Order & Dependencies

1. **Phase 0 — Repository Audit & Documentation (Complete)**
   - Deliverables: `INITIAL_AUDIT.md`, `IMPLEMENTATION_PLAN.md`, `ARCHITECTURE.md`, `ROADMAP.md`, `KNOWN_LIMITATIONS.md`.
2. **Phase 1 — Foundation, Educational Lab Preservation & Reliability**
   - Restore separated educational lab targets (`lab/vulnerable_app.py` with safe localhost-only default binding and `debug=False`, and `lab/fixed_app.py`), `.env.example`, and local lab simulation routes.
   - Verify no secrets are committed and security headers/cookie protections are configured properly.
3. **Phase 2 — AuditPro Python Core & Finding Engine (`auditpro/core/`, `auditpro/database.py`)**
   - SQLite schema (`auditpro.db`) shared cleanly between Python `sqlite3` and Node.js `node:sqlite`.
   - Standardized Finding model, CVSS 4.0 vector validator & deterministic base score calculator, CWE & OWASP Top 10:2025 / OWASP API Top 10:2023 mappings, fingerprint-based deduplication, and full validation/retest state machine.
   - Unit tests via `python3 -m unittest`.
4. **Phase 3 — Scanner Adapter Layer & CLI (`auditpro/scanners/`, `secureaudit.py`)**
   - `doctor` environment checker (honest tool/version reporting).
   - Adapters for Bandit, Semgrep, Gitleaks, pip-audit, Trivy, OWASP ZAP, plus a working built-in Python/JS SAST analyzer and dependency manifest parser so real scans execute even when external CLI binaries are not installed.
   - Strict subprocess argument lists (no `shell=True`).
5. **Phase 4 — Scope & Assessment Management (`auditpro/core/scope.py`, `assessment.py`)**
   - Assessment status lifecycle (`Draft → Awaiting Authorization → Authorized → In Progress → Validation Pending → Completed → Archived`).
   - Centralized `ScopeManager` enforcing domain/URL/CIDR allowlists, exclusions, expiration dates, active-scan authorization flags, and SSRF defenses (blocking cloud metadata, alternate IP encodings, private networks unless explicitly authorized as local lab).
6. **Phase 5 — Evidence Vault & Report Generation (`auditpro/evidence/`, `auditpro/reports/`)**
   - SHA-256 evidence integrity hashing, path traversal confinement, file size/type validation, and automatic secret/PII redaction before reporting.
   - Real HTML, JSON, and valid multi-page PDF 1.4 report generation covering all 16 required sections.
7. **Phase 6 — AuditPro Web Platform (React + TypeScript + Express + `node:sqlite`)**
   - 13-section enterprise dark workspace (Overview, Assessments, Scope Manager, Vulnerability Findings, SAST Scanner, DAST Scanner, API Security, Dependencies, Evidence Vault, Reports, Scan History, Settings, Audit Logs).
   - Server-enforced RBAC (`Admin`, `Tester`, `Viewer`), first-run Admin bootstrap/login, audit logging, and interactive Educational Lab comparison.
8. **Phase 7 — API Security Module**
   - OpenAPI 3.x & Postman Collection v2.1 parser, endpoint inventory, auth/method analysis, OWASP API Security Top 10:2023 manual validation checklist, and crAPI lab target profile.
9. **Phase 8 — CI/CD & Verification**
   - `.github/workflows/{tests,security,dependency-review}.yml`.
   - Full `unittest` suite, CLI smoke tests, TypeScript `tsc --noEmit` + Vite production build verification.

---

## Acceptance Criteria

- [x] Phase 0 documents authored from actual repository inspection.
- [ ] `lab/vulnerable_app.py` and `lab/fixed_app.py` preserved with safe defaults.
- [ ] `python3 secureaudit.py` CLI (`doctor`, `validate-scope`, `sast`, `dependencies`, `scan`, `findings list`, `report`) works end-to-end.
- [ ] Scope enforcement & SSRF protections verified by automated tests.
- [ ] HTML, PDF, and JSON reports generated and verified.
- [ ] Web UI on port 3000 wired to real SQLite persistence with RBAC and Audit Logs.
- [ ] Python `unittest` suite and TypeScript/Vite build pass with zero regressions.
