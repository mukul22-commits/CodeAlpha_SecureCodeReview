# AuditPro v1.2 — Known Limitations & Environment Constraints

## 1. Offline Container / External Feed Boundaries
- **EPSS, CISA KEV & Public Exploit Feeds**: The runtime environment does not include configured external feeds for FIRST EPSS percentiles, the CISA Known Exploited Vulnerabilities (KEV) catalog, or live exploit-DB intelligence. Module 1 explicitly displays these signals as **Unavailable** rather than fabricating values.
- **External CLI Security Scanners**: As confirmed by `python3 secureaudit.py doctor`, the optional third-party binaries `bandit`, `semgrep`, `pip-audit`, `gitleaks`, `trivy`, `checkov`, and `zaproxy` are **not installed** in this container (`installed: false`). Built-in Python AST SAST, IP-pinned Passive HTTP DAST, Manifest Inventory parsing, and historical Bandit JSON ingestion remain fully operational; Scanner Intelligence clearly surfaces unavailable CLI tools.
- **Dependency CVE Reachability**: Built-in manifest parsing extracts package names and pinned versions cleanly from `package.json` / `requirements.txt`, while live CVE lookups depend on installing `pip-audit` or importing external advisory records into `dependencies`.

## 2. Database & Architecture Scope
- **SQLite Concurrency**: AuditPro uses single-node SQLite (`node:sqlite` + Python `sqlite3`) with `BEGIN IMMEDIATE` write transactions. High-concurrency multi-host deployments would require migrating persistence to a centralized RDBMS.
- **Browser Visual Execution**: In this headless sandbox without a Chromium binary installed, responsive behavior across `1440px`, `1280px`, `768px`, and `375px` was verified via CSS grid/flexbox audit and container-width wrapping fixes rather than pixel screenshot diffs.
