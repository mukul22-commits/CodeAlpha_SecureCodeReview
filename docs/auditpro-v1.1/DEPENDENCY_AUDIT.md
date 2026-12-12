# AuditPro v1.1 — Dependency & Supply-Chain Audit

- **Audit Date:** 2026-12-12
- **Manifests Inspected:** `package.json`, `bun.lock` (No `requirements.txt` exists for AuditPro core; Python engine uses Python `3.11.2` standard library exclusively)

---

## 1. Node.js / Frontend Supply-Chain Audit

- **Command Executed:** `bun audit` (`bun audit v1.4.5`)
- **Result:** **0 known vulnerabilities** across **212 packages** checked (`212.00ms`).
- **Notable Dependencies Added in v1.1:**
  - `@pandatix/js-cvss` (`^0.4.4`): Pure JS/TS CVSS specification library used during cross-validation of `src/utils/cvss4.ts` and `auditpro/core/cvss.py` across 9 FIRST reference vectors (production UI/engine relies on self-contained exact FIRST lookup implementations with `@pandatix/js-cvss` clean in `bun audit`).
- **Core Stack (`package.json`):** `express ^5.3.0`, `react ^19.3.1`, `react-dom ^19.3.1`, `lucide-react ^1.91.0`, `cookie-parser ^1.4.7`, `ejs ^7.0.2`, `vite ^8.4.2`, `tailwindcss ^4.3.5`, `typescript ^7.0.2`, `tsx ^4.23.15`.

---

## 2. Python Runtime & External Scanner Status

- **Python Core Dependencies:** Zero third-party Python packages required at runtime; `auditpro/` relies exclusively on Python 3.11 standard library (`sqlite3`, `ipaddress`, `http.client`, `ast`, `hashlib`, `pathlib`, `urllib.parse`, `html`, `subprocess`).
- **External CLI Scanners Checked (`python3 secureaudit.py doctor`):**
  - `python3` (`3.11.2`): Installed
  - `node` (`v22.23.5`), `npm` (`10.9.9`): Installed
  - `bandit`, `semgrep`, `pip-audit`, `gitleaks`, `trivy`, `checkov`, `zaproxy`: **Not installed (`unavailable`)** in this container.
- **Mitigation:** `.github/workflows/dependency-review.yml` and `.github/workflows/security.yml` run `npm audit --audit-level=high` and AuditPro's built-in AST SAST check as mandatory CI gates, while pinning optional external scanner jobs (`bandit==1.8.3`, `semgrep==1.109.0`, `aquasecurity/trivy-action@0.28.0`) in GitHub Actions runners where pip/Docker tools are available.
