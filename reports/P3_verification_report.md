# Phase 3 — Security Verification Layer Report

**Date:** 2026-08-08
**Scope:** `fixed_app.py` (fixed implementation) vs `vulnerable_app.py` (intentional baseline)
**Tooling:** pytest 9.1.1, Bandit 1.9.4, Python 3.14.6

## 1. Test Suite (pytest)

Located in `tests/`, run with `python -m pytest tests/ -v`.

| File | Coverage |
|---|---|
| `tests/conftest.py` | Shared fixtures: isolated temp SQLite DB, per-test DB reset, rate-limiter reset, CSRF token, user registration |
| `tests/test_sql_injection.py` | Auth-bypass payloads, parameterized search, register payload rejection, DB integrity |
| `tests/test_xss.py` | Reflected XSS in `/search`, XSS in login error, malicious username registration, safe dashboard rendering |
| `tests/test_path_traversal.py` | Escapes via `../` and encoded paths, root files, missing file 404, allowed file 200 |
| `tests/test_command_injection.py` | Metacharacter payloads (`; | & $() \` %0a`), invalid host formats, valid host 200 |
| `tests/test_auth.py` | Successful login, wrong password, unknown user, PBKDF2 round-trip/salt, malformed hash, duplicate registration (409), unauthorized dashboard redirect, CSRF missing/wrong, brute-force rate limit (429) |
| `tests/test_security_headers.py` | Header presence across routes, header values, session cookie flags (HttpOnly, SameSite=Lax), signed non-pickle cookie |
| `tests/test_routes.py` | Home 200, custom 404, `/debug` removed, 500/429 handlers (no stack traces), username/password validation, malformed input, missing form fields |

**Result: 46 passed, 0 failed.**
Evidence: `reports/pytest_verification_results.txt`

## 2. Bandit Static Analysis

Original evidence files `reports/bandit_report_vulnerable.html` and
`reports/bandit_report_fixed.html` were **not modified or deleted**. New, clearly
labelled reports were generated.

| Artifact | Target | Result |
|---|---|---|
| `reports/bandit_vulnerable_baseline.html` / `.json` | **Vulnerable baseline** (`vulnerable_app.py`) | 13 findings (3 High, 5 Medium, 5 Low) |
| `reports/bandit_fixed_implementation.html` / `.json` | **Fixed implementation** (`fixed_app.py`) | 0 issues (2 justified `# nosec` suppressions) |

Baseline findings (Bandit 1.9.4): B324 (MD5, CWE-327, HIGH), B605 (shell, CWE-78,
HIGH), B201 (debug, CWE-94, HIGH), B608 x3 (SQLi, CWE-89, MEDIUM), B301 (pickle,
CWE-502, MEDIUM), B104 (bind all interfaces, CWE-605, MEDIUM), B403 (pickle import,
LOW), B105 x2 (hardcoded passwords, CWE-259, LOW), B607/B602 (subprocess, CWE-78,
LOW).

Fixed implementation shows 0 issues; the two `# nosec B404` / `# nosec B603`
suppressions are justified in-code (strict host allowlist, argument-list execution).

## 3. Python Syntax Checks

`python -m py_compile fixed_app.py vulnerable_app.py` — **PASS** (no syntax errors).

## 4. Claims Made

- SQL injection, XSS, path traversal and command injection are **prevented** in the
  fixed implementation (verified by the negative tests above).
- Password storage uses salted PBKDF2-HMAC-SHA256 with constant-time comparison
  (verified by `test_auth.py`).
- No unverified fix is claimed; every category above has a passing test.
