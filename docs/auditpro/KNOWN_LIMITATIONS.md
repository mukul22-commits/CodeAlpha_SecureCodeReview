# AuditPro Known Limitations & Honest Boundaries

1. **External Scanner Availability in Containerized Runtime:**
   - In the current AI Studio container (`Node.js v22.23.5` + `Python 3.11.2` stdlib without `pip`), third-party CLI scanners (`bandit`, `semgrep`, `gitleaks`, `pip-audit`, `trivy`, `checkov`, `zaproxy`) are not pre-installed.
   - `secureaudit.py doctor` and the Web UI Scanner Console report exact tool availability honestly (`unavailable` vs `installed`). When external tools are absent, built-in static analysis (Python AST + JS/TS pattern inspection), passive HTTP inspection, and historical Bandit JSON ingestion remain functional without fabricating external tool executions.
2. **OWASP ZAP / Active DAST Execution:**
   - Active DAST scanning requires an explicitly authorized assessment scope with `allow_active` enabled and a reachable OWASP ZAP API daemon (`ZAP_API_URL`) or local HTTP target. Passive inspection checks real HTTP headers, cookies, and response metadata; it does not claim full active exploitation coverage.
3. **CVSS 4.0 Scoring Scope:**
   - AuditPro validates full `CVSS:4.0/...` vectors and computes deterministic base severity scores from base metrics (`AV`, `AC`, `AT`, `PR`, `UI`, `VC`, `VI`, `VA`, `SC`, `SI`, `SA`). Threat/Environmental macro-vectors default to `X` (Not Defined) unless specified, and analysts must supply a human scoring rationale.
4. **Dependency Vulnerability Advisories:**
   - Without `pip-audit` or `trivy` installed, dependency scanning catalogs real installed/declared packages from `package.json` / `package-lock.json` / `requirements.txt` and flags known insecure patterns or unpinned ranges, rather than inventing CVE records.
5. **Ephemeral Container Storage:**
   - In cloud preview containers, `data/auditpro.db` and `evidence/` files persist across requests during the container lifecycle but reset if the ephemeral container is recycled.
6. **Educational Lab Boundaries:**
   - `lab/vulnerable_app.py` and the `/lab/vulnerable/*` sandbox endpoints exist strictly for local, authorized demonstration and comparison. They bind to localhost only and must never be exposed as production endpoints.
