# AuditPro Product Roadmap

## MVP (v1.0 — Current Delivery)

- **Core Assessment & Scope Engine:** Full lifecycle management (`Draft` → `Archived`), allowlist/exclusion rules, expiration validation, and SSRF protection.
- **Standardized Finding Engine:** CVSS 4.0 vector/score storage with justification, CWE & OWASP Top 10:2025 mappings, fingerprint deduplication, and validation/retest audit trail.
- **SAST & Dependency Analysis:** Real adapters for Bandit, Semgrep, Gitleaks, pip-audit, and Trivy, backed by a built-in Python/JS static analyzer and dependency manifest parser (`package.json` / `requirements.txt`) for zero-dependency portability.
- **DAST & Educational Lab:** Passive HTTP security header/cookie/exposure scanner, OWASP ZAP adapter, and isolated local vulnerable vs. fixed lab comparison endpoints.
- **API Security Module:** OpenAPI 3.x & Postman v2.1 collection importer, endpoint inventory, and OWASP API Security Top 10:2023 manual review workflow.
- **Evidence Vault & Reporting:** SHA-256 evidence integrity verification, secret redaction, and real HTML, PDF, and JSON assessment reports.
- **Web Console & CLI:** 13-view responsive React console + `secureaudit.py` CLI sharing `data/auditpro.db`.

---

## v1.5 — Extended Tooling & Lab Targets (Planned)

- Native OWASP ZAP Docker sidecar orchestration for automated active lab scanning against OWASP Juice Shop and OWASP crAPI.
- Checkov IaC adapter execution with Terraform/Dockerfile rule sets.
- Playwright end-to-end UI & security regression suite.

## v2.0 — Enterprise Multi-Tenant Scale (Future)

- PostgreSQL database backend with row-level assessment isolation.
- Celery + Redis asynchronous scan worker queue for long-running DAST jobs.
- Dedicated FastAPI microservice backend option alongside Docker Compose deployment.
- Automated retest scheduling and Jira/GitHub Issues bidirectional sync.
