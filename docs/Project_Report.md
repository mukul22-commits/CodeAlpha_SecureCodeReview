# Project Report — Secure Code Review (CodeAlpha Task 3)

**Author:** Mukul Sharma
**Date:** 2026-08-08
**Repository:** `CodeAlpha_SecureCodingReview`
**Task:** CodeAlpha Internship — Task 3: Secure Code Review

---

## 1. Abstract

This report documents a security review, remediation, and automated verification
of a deliberately vulnerable Flask web application. The exercise follows a
defensive software-development lifecycle: threat-oriented source review, static
analysis with Bandit, remediation in a hardened implementation, and a pytest
regression suite that reproduces attack payloads to prove the fixes hold. The
project is strictly educational and is not a commercial security product.

## 2. Scope and Methodology

**In scope:** `vulnerable_app.py` (baseline), `fixed_app.py` (remediated), SQLite
data layer, session handling, all HTTP routes, repository hygiene.

**Methodology:**

1. Manual source inspection against common web-application weakness classes
   (OWASP Top 10 / CWE).
2. Static analysis with Bandit 1.9.4 on both implementations.
3. Remediation applied only to `fixed_app.py`.
4. Automated security regression tests (pytest) that submit real attack payloads
   and assert rejection.
5. Final release audit: compilation, full test suite, repository-wide Bandit scan,
   secret scan, link and structure verification.

## 3. Threat Model (simplified)

| Asset | Threat | Impact if exploited |
|---|---|---|
| `users` table (credentials) | SQL injection | Authentication bypass, data exfiltration |
| Server file system | Path traversal | Arbitrary file read |
| Operating system | Command injection | Full host compromise |
| Session identity | Cookie forgery / deserialization | Account takeover, RCE |
| Password database | Weak hashing / brute force | Credential disclosure |

## 4. Findings Summary

**Vulnerable baseline:** 14 vulnerability classes identified (11 distinct issue
areas, plus line-level variants) — 6 High, 5 Medium, 3 Low.

**Remediated implementation:** 0 Bandit findings; 46/46 security tests pass.

The most severe issues:

- **CWE-89 SQL Injection** (`vulnerable_app.py:35,69,97`) — f-string query
  construction enabled `' OR 1=1 --` authentication bypass and data exfiltration.
  Fixed with parameterized statements.
- **CWE-502 Insecure Deserialization** (`vulnerable_app.py:40,59`) — attacker-
  controlled `pickle` payload in a cookie permits remote code execution. Fixed by
  replacing client-trusted data with server-side signed Flask sessions.
- **CWE-78 Command Injection** (`vulnerable_app.py:88`) — `os.popen` on raw input
  permitted arbitrary command execution. Fixed with a strict host allowlist and
  argument-list `subprocess.run` (no shell).
- **CWE-22 Path Traversal** (`vulnerable_app.py:77`) — fixed by canonical path
  resolution (`os.path.commonpath`) enforced against an allowlisted base directory.

## 5. Security Controls Implemented

| Control | Implementation |
|---|---|
| SQL injection prevention | Parameterized queries for all statements |
| XSS prevention | `markupsafe.escape` + Jinja autoescaping |
| Password storage | PBKDF2-HMAC-SHA256, 100,000 iterations, 16-byte random salt |
| Password verification | `hmac.compare_digest` (constant-time) |
| Secret management | `APP_SECRET_KEY` environment variable; fails closed in production |
| Session security | Signed cookie; HttpOnly, SameSite=Lax, configurable Secure; no pickle |
| Path traversal | `os.path.commonpath` base-directory enforcement |
| Command injection | Strict host regex (IPv4/hostname labels), no shell |
| Security headers | X-Frame-Options, X-Content-Type-Options, CSP, Referrer-Policy, Permissions-Policy, HSTS |
| Error handling | Custom 404/500/429 pages, no stack traces |
| Input validation | Username/password/host format validation, length caps |
| CSRF | Per-session token enforced on all state-changing POST routes |
| Brute-force mitigation | In-memory login rate limiting (5 attempts / 300 s) |

## 6. Verification Results

| Check | Command | Result |
|---|---|---|
| Syntax | `python -m compileall .` | Pass |
| Security tests | `python -m pytest tests/ -v` | 46 passed, 0 failed |
| Static analysis (fixed) | `python -m bandit -r fixed_app.py` | 0 issues |
| Static analysis (baseline) | `python -m bandit -r vulnerable_app.py` | 13 findings (3H/5M/5L) |
| Repository-wide scan | `python -m bandit -r . --exclude tests` | 0 issues |

Evidence artifacts are stored in `reports/`.

## 7. Evidence

- `reports/SECURITY_REVIEW.md` — detailed findings with CWE mapping.
- `reports/bandit_vulnerable_baseline.{html,json}` — baseline scan.
- `reports/bandit_fixed_implementation.{html,json}` — fixed scan.
- `reports/pytest_verification_results.txt` — full test output.
- `reports/FINAL_VERIFICATION.md` — final release audit.
- `SECURITY_AUDIT.md` — pre-change audit (Phase 1).
- `screenshots/*.png` — captures of the fixed application.

## 8. Limitations

- The login rate limiter is in-memory (per-process, resets on restart); a
  production deployment would require a shared store.
- CSRF protection is a hand-rolled token mechanism; Flask-WTF is recommended for
  production.
- The session `Secure` flag is opt-in via `SESSION_COOKIE_SECURE=1`; TLS
  termination is the operator's responsibility.
- The application does not implement password-rotation policies or breach
  notifications.
- `database/*.db` files contain a sample PBKDF2 hash; they are demonstration data
  and should not be reused.
- No CI/CD pipeline is configured.
- The authenticated dashboard could not be captured as a screenshot because it
  requires an interactive session.

## 9. Conclusion

The review demonstrates that common, high-impact web application vulnerabilities
can be identified through systematic inspection and static analysis, and
remediated with well-established secure-coding controls. Every remediation is
backed by a passing automated test, and the vulnerable baseline remains available
unmodified for educational comparison. The project is complete for CodeAlpha
Task 3 submission.

## 10. References

- OWASP Top 10 (2021) — https://owasp.org/Top10/
- MITRE CWE — https://cwe.mitre.org/
- Bandit — https://bandit.readthedocs.io/
- Flask Documentation — https://flask.palletsprojects.com/
