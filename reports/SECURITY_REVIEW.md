# Security Code Review Report

**Date:** 2026-08-06 (review) / 2026-08-08 (corrected for accuracy)
**Reviewer:** Mukul
**Method:** Manual inspection + Bandit static analysis (Python)
**Target:** Flask web application (`vulnerable_app.py`), Python 3.14

## Executive Summary

A Flask web application was reviewed and **14 vulnerability classes** were
identified in the vulnerable baseline (11 distinct issue areas plus line-level
variants). The highest-risk issues are SQL injection (authentication bypass and
data theft), insecure deserialization enabling remote code execution, OS command
injection (full host takeover) and path traversal.

Severity distribution of the findings below: **6 High, 5 Medium, 3 Low**.

All findings were remediated in `fixed_app.py` and verified with an automated
pytest security suite (46 tests) and Bandit static analysis (0 issues on the
fixed implementation).

## Findings

| # | Location | CWE | Severity | Description | Remediation (fixed_app.py) |
|---|----------|-----|----------|-------------|----------------------------|
| 1 | `login()` | CWE-89 | High | SQL injection: `' OR 1=1 --` bypasses auth | Parameterized queries |
| 2 | `search()` | CWE-89 | High | SQL injection in `LIKE` query | Parameterized query |
| 3 | `register()` | CWE-89 | Medium | SQL injection in `INSERT` | Parameterized INSERT + UNIQUE constraint |
| 4 | `search()` | CWE-79 | Medium | Reflected XSS via `?q=<script>` | `escape()` output encoding |
| 5 | module constant | CWE-798 | High | Hardcoded DB credential `admin123` | Secrets via environment |
| 6 | module constant | CWE-798 | Medium | Hardcoded weak Flask secret key | `APP_SECRET_KEY` env var |
| 7 | `md5_hash()` | CWE-327 | Medium | MD5 password hashing (crackable) | PBKDF2-HMAC-SHA256, 100k iters, salt |
| 8 | `login()` / `dashboard()` | CWE-502 | High | `pickle.loads` on user cookie → RCE | Signed Flask sessions |
| 9 | `/download` | CWE-22 | High | Path traversal reads any file | `os.path.commonpath` base allowlist |
| 10 | `/ping` | CWE-78 | High | `os.popen` command injection | Strict host regex + arg-list subprocess |
| 11 | `/debug` | CWE-200 | Medium | System information disclosure | Route removed |
| 12 | `/download` error | CWE-209 | Low | Filesystem error messages leaked | Generic 403/404/500 responses |
| 13 | `app.run()` | CWE-94 / CWE-605 | High / Medium | `debug=True` + bind `0.0.0.0` | `debug=False`, bind `127.0.0.1` |
| 14 | session cookie | CWE-614 | Medium | Cookie without HttpOnly/Secure | HttpOnly, SameSite=Lax, configurable Secure |

Additional controls added in the fixed implementation (missing in baseline):
CSRF protection on all POST routes (CWE-352) and login rate limiting (CWE-307).

## Reproduction (lab only)

- SQLi: `POST /login` username = `' OR '1'='1`
- XSS: `GET /search?q=<script>alert(1)</script>`
- Traversal: `GET /download?file=../../../../Windows/win.ini`
- RCE: `GET /ping?host=8.8.8.8;whoami`

Each of these is rejected by `fixed_app.py` (verified by the pytest suite).

## Secure coding best practices applied

1. Never trust input — validate, whitelist, escape on output.
2. Parameterized queries for ALL database access.
3. Secrets via environment variables, never in source.
4. Use modern KDFs (PBKDF2/bcrypt/argon2), never MD5/SHA1.
5. Never deserialize untrusted data (no pickle).
6. Run with least privilege, disable debug, bind localhost.
7. Add security headers (CSP, X-Frame-Options, nosniff, HSTS).
8. Enforce CSRF tokens and brute-force protections on authentication.

## Bandit results (Bandit 1.9.4, regenerated 2026-08-08)

- `vulnerable_app.py` (baseline): **13 findings — 3 High, 5 Medium, 5 Low**
  (B324 MD5, B605/B602/B607 shell, B201 debug, B608 SQLi x3, B301 pickle,
  B104 bind-all, B403 pickle import, B105 hardcoded passwords x2).
- `fixed_app.py` (fixed): **0 findings** (2 justified `# nosec` suppressions).

Reports: `reports/bandit_vulnerable_baseline.{html,json}`,
`reports/bandit_fixed_implementation.{html,json}`.

## Verification

`python -m pytest tests/ -v` — 46 passed, 0 failed.
Evidence: `reports/pytest_verification_results.txt`, `reports/FINAL_VERIFICATION.md`.
