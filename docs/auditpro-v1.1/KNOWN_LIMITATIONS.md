# AuditPro v1.1 — Known Limitations & Residual Risks

1. **Unavailable Optional CLI Security Binaries in Runtime Container:**
   - `bandit`, `semgrep`, `pip-audit`, `gitleaks`, `trivy`, `checkov`, and `zaproxy` are absent in this container (`python3 secureaudit.py doctor`). AuditPro honestly marks scan jobs invoking those tools as `unavailable` and does not fabricate findings or clean statuses.
   - Full third-party SAST/SCA coverage requires running AuditPro in an environment (or GitHub Actions runner via `.github/workflows/security.yml` & `dependency-review.yml`) where those external binaries are installed.
2. **Python Dependency CVE Lookup (`pip-audit`) Unavailable Offline:**
   - `auditpro/scanners/dependency_audit.py` inventories npm `package.json` and `requirements.txt` manifests cleanly, while `bun audit` verified 212 npm packages (`0` advisories). If third-party PyPI packages are added later, `pip-audit` must be installed to perform PyPA advisory lookups.
3. **In-Memory Session Store:**
   - `activeSessions` in `server.ts` is stored strictly in memory for fail-closed behavior and instant revocation without persistent credential leakage; restarting the Node server invalidates active Bearer tokens and requires re-login.
4. **Reverse Proxy Trust Model (`AUDITPRO_TRUST_PROXY`):**
   - `trust proxy` defaults to `false` to block header spoofing. When deploying behind a trusted reverse proxy (e.g., nginx on loopback), operators must set `AUDITPRO_TRUST_PROXY=loopback` so client IP attribution reflects the proxy's forwarded client IP rather than `127.0.0.1`.
5. **Best-Effort Pattern-Based Evidence Redaction:**
   - `redact_secrets()` redacts standard Bearer/Basic headers, cookies, JWTs, AWS keys, and common secret key-value patterns. Proprietary token formats without standard prefixes still require assessor review before external sharing.
6. **Preserved Intentionally Vulnerable Educational Target (`/lab/vulnerable`, `lab/vulnerable_app.py`):**
   - Preserved intact for security demonstration and baseline comparison (`7` intentional findings detected by built-in AST SAST). It must remain strictly confined to controlled demonstration environments and never exposed on untrusted public networks.
