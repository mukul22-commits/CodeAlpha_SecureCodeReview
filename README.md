# AuditPro — Web Application Security Assessment Platform

> Evolved from **CodeAlpha Task 3 (`CodeAlpha_SecureCodeReview`)** into a modular, evidence-driven VAPT & Application Security Engineering platform.

---

## Overview

AuditPro helps security practitioners organize authorized engagements, enforce target scope and SSRF boundaries, execute SAST/DAST/dependency scanners safely, normalize findings with **CVSS 4.0**, **CWE**, and **OWASP Top 10:2025 / API Top 10:2023** mappings, manage evidence with SHA-256 integrity verification and secret redaction, and generate professional **HTML, PDF, and JSON** security assessment reports.

The original CodeAlpha Task 3 educational lab comparison is preserved in `lab/vulnerable_app.py` (strictly bound to localhost with `debug=False`) and `lab/fixed_app.py`, alongside historical Bandit 1.9.4 and pytest evidence in `reports/`.

---

## Key Capabilities

- **Assessment & Scope Manager:** Lifecycle workflow (`Draft → Awaiting Authorization → Authorized → In Progress → Validation Pending → Completed → Archived`), domain/URL/CIDR allowlists, exclusion rules, expiration checks, active-scan approval gates, and SSRF protection (`169.254.169.254`, alternate IP encodings, and unauthorized private networks blocked).
- **Unified Finding Engine:** Standardized finding model with deterministic CVSS 4.0 vector validation and scoring, CWE & OWASP mappings, fingerprint deduplication, manual severity overrides with justification, and full audit history.
- **SAST, Dependency & DAST Adapters:**
  - Adapters for **Bandit**, **Semgrep**, **Gitleaks**, **pip-audit**, **Trivy**, and **OWASP ZAP** with honest availability reporting (`secureaudit.py doctor`).
  - Built-in **Python AST SAST analyzer**, **manifest dependency inventory** (`package.json` / `requirements.txt`), and **SSRF-safe passive HTTP inspector** so real scans run even in minimal environments without external binaries.
- **API Security Module:** OpenAPI 3.x and Postman Collection v2.1 JSON importer with OWASP API Security Top 10:2023 manual validation workflow.
- **Evidence Vault:** File extension and 5 MB size validation, canonical path confinement, SHA-256 integrity verification, and automatic redaction of Bearer tokens, cookies, API keys, passwords, and emails.
- **Professional Reporting:** 16-section **HTML**, **PDF 1.4**, and **JSON** exports with explicit testing-basis disclosures and redacted evidence.
- **Enterprise Web Console & RBAC:** 13-view dark workspace (`server.ts` + React + Vite + Tailwind CSS + `node:sqlite`) with `Admin`, `Tester`, and `Viewer` roles and immutable audit logging.

---

## Architecture

- **Frontend:** React 19, TypeScript, Tailwind CSS v4, Lucide icons (`src/`)
- **Backend API & Lab Server:** Express + Node.js 22 `node:sqlite` (`server.ts`, port `3000`)
- **Python Core & CLI:** Python 3.11+ stdlib (`secureaudit.py` + `auditpro/`) sharing `data/auditpro.db`
- **Educational Lab Targets:** `lab/vulnerable_app.py`, `lab/fixed_app.py`, `/lab/vulnerable`, `/lab/fixed`

See [`docs/auditpro/ARCHITECTURE.md`](docs/auditpro/ARCHITECTURE.md) and [`docs/auditpro/INITIAL_AUDIT.md`](docs/auditpro/INITIAL_AUDIT.md) for complete documentation.

---

## Setup & Installation

### 1. AI Studio / Node.js + Python Runtime

```bash
npm install
npm run build
npm run dev
# Platform runs on http://0.0.0.0:3000
```

### 2. Kali Linux (Python 3.12+ & Optional External Scanners)

```bash
git clone https://github.com/mukul22-commits/CodeAlpha_SecureCodeReview.git
cd CodeAlpha_SecureCodeReview
git checkout feature/auditpro-v1

python3 -m venv .venv
source .venv/bin/activate
pip install bandit semgrep pip-audit
npm install
npm run dev
```

### 3. Windows 11

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install bandit semgrep pip-audit
npm install
npm run dev
```

Configure optional environment variables using [`.env.example`](.env.example).

---

## CLI Usage (`secureaudit.py`)

```bash
python3 secureaudit.py --help
python3 secureaudit.py doctor
python3 secureaudit.py sast --path ./lab
python3 secureaudit.py dependencies --path .
python3 secureaudit.py validate-scope --target http://127.0.0.1:3000/lab/vulnerable --assessment-id ASM-LAB-VULN
python3 secureaudit.py scan --target http://127.0.0.1:3000/lab/vulnerable --assessment-id ASM-LAB-VULN --mode passive
python3 secureaudit.py findings list
python3 secureaudit.py report --assessment-id ASM-LAB-VULN --format html
python3 secureaudit.py report --assessment-id ASM-LAB-VULN --format pdf
```

---

## Testing

```bash
# Python unit & integration suite
python3 -m unittest discover -s tests -v

# TypeScript typecheck & production bundle build
npm run lint
npm run build
```

---

## Known Limitations & Responsible Use

- See [`docs/auditpro/KNOWN_LIMITATIONS.md`](docs/auditpro/KNOWN_LIMITATIONS.md) for container tool availability and scope boundaries.
- Only test targets for which you hold explicit written authorization. `lab/vulnerable_app.py` and `/lab/vulnerable` are intentionally insecure educational targets and must never be exposed to untrusted networks.

## License

MIT — see [`LICENSE.txt`](LICENSE.txt).
