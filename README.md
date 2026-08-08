# 🔒 CodeAlpha Secure Coding Review

[![Python](https://img.shields.io/badge/Python-3.14-blue)](https://www.python.org)
[![Flask](https://img.shields.io/badge/Flask-3.0-black)](https://flask.palletsprojects.com)
[![Bandit](https://img.shields.io/badge/Bandit-Static%20Analysis-green)](https://bandit.readthedocs.io)
[![Tests](https://img.shields.io/badge/tests-46%20passed-brightgreen)](https://docs.pytest.org)

---

## Project Overview

This project is a **CodeAlpha Internship Task 3 — Secure Code Review** submission.

It demonstrates a complete, professional security code review of a deliberately
vulnerable Flask web application. The repository contains:

- `vulnerable_app.py` — an **intentionally insecure** baseline that contains
  11 documented vulnerability classes (SQL injection, XSS, path traversal, command
  injection, insecure deserialization, weak hashing, and more). It is for education
  and comparison **only** and must never be deployed.
- `fixed_app.py` — a **hardened secure implementation** that remediates every
  identified vulnerability and adds defense-in-depth controls.
- A pytest security verification suite (46 tests), Bandit static-analysis reports,
  an audit report, and full documentation.

## CodeAlpha Task 3 Identification

- **Task:** Task 3 — Secure Code Review
- **Repository:** `CodeAlpha_SecureCodingReview`
- **Scope:** manual security review, static analysis (Bandit), remediation, and
  automated security verification of a Flask + SQLite application
- **Author:** Mukul Sharma

## Security Objectives

1. Identify common web application vulnerabilities (OWASP Top 10 classes) in a
   realistic Flask application.
2. Demonstrate correct remediation with secure coding practices.
3. Validate remediations with static analysis and automated security regression tests.
4. Keep the vulnerable and secure implementations clearly separated and labelled so
   the project remains educational.

## Architecture

A minimal Flask application with a SQLite backend and server-rendered HTML.

```
┌─────────────┐   HTTP    ┌──────────────────────────────┐   SQLite   ┌───────────────┐
│  Browser    │ ────────► │ Flask (fixed_app.py)         │ ─────────► │ users table   │
│  (client)   │ ◄──────── │  · parameterized queries     │ ◄────────  │ (PBKDF2 hash) │
└─────────────┘           │  · signed session cookies    │            └───────────────┘
                          │  · CSRF tokens               │
                          │  · security headers          │
                          │  · rate-limited login        │
                          └──────────────────────────────┘
```

Routes in both implementations: `/` (home), `/login`, `/dashboard`, `/search`,
`/download`, `/ping`, `/register`. `vulnerable_app.py` additionally exposes `/debug`
(removed in the fixed version). The fixed version adds a custom 404, 500 and 429
error page and an `after_request` security-header middleware.

## Vulnerability Table (vulnerable baseline)

| # | Component | CWE | Severity | Description |
|---|-----------|-----|----------|-------------|
| 1 | `login()` | CWE-89 | High | SQL injection — `' OR 1=1 --` bypasses authentication |
| 2 | `search()` | CWE-89 | High | SQL injection in `LIKE` query |
| 3 | `register()` | CWE-89 | Medium | SQL injection in `INSERT` statement |
| 4 | `search()` | CWE-79 | Medium | Reflected XSS via `?q=<script>` |
| 5 | module constant | CWE-798 | High | Hardcoded credential `DB_PASSWORD = "admin123"` |
| 6 | module constant | CWE-798 | Medium | Hardcoded weak Flask `SECRET_KEY` |
| 7 | `md5_hash()` | CWE-327 | Medium | Unsalted MD5 password hashing |
| 8 | `login()` / `dashboard()` | CWE-502 | High | `pickle` serialized into a cookie → RCE on load |
| 9 | `/download` | CWE-22 | High | Path traversal reads arbitrary files |
| 10 | `/ping` | CWE-78 | High | OS command injection via `os.popen` |
| 11 | `/debug` | CWE-200 | Medium | System information disclosure (`systeminfo`) |
| 12 | `/download` error | CWE-209 | Low | Filesystem error messages exposed to users |
| 13 | `app.run()` | CWE-94 / CWE-605 | High / Medium | Debug mode enabled + bind `0.0.0.0` |
| 14 | session cookie | CWE-614 | Medium | Cookie set without `HttpOnly`/`Secure` |

## CWE Mapping

| CWE ID | Name | Location (baseline) | Remediation (fixed) |
|--------|------|---------------------|----------------------|
| CWE-89 | SQL Injection | `vulnerable_app.py:97,151,222` | Parameterized queries (`?` placeholders) |
| CWE-79 | Cross-Site Scripting | `vulnerable_app.py:153` | `escape()` output encoding |
| CWE-798 | Hardcoded Credentials | `vulnerable_app.py:12-13` | `APP_SECRET_KEY` env var |
| CWE-327 | Broken/Weak Hash | `vulnerable_app.py:54` | PBKDF2-HMAC-SHA256 + salt |
| CWE-502 | Insecure Deserialization | `vulnerable_app.py:102,128` | Signed Flask sessions, no pickle |
| CWE-22 | Path Traversal | `vulnerable_app.py:172` | `os.path.commonpath` base-dir allowlist |
| CWE-78 | OS Command Injection | `vulnerable_app.py:203` | Host allowlist + argument-list subprocess |
| CWE-200 | Information Exposure | `vulnerable_app.py:229` | Route removed |
| CWE-209 | Error Message Disclosure | `vulnerable_app.py:195` | Generic 403/404/500 responses |
| CWE-94 / CWE-605 | Debug / Bind All | `vulnerable_app.py:232` | `debug=False`, bind `127.0.0.1` |
| CWE-614 | Cookie Scope | `vulnerable_app.py:104` | HttpOnly + SameSite=Lax + configurable Secure |
| CWE-352 | CSRF (missing control) | n/a (absent) | Per-request CSRF tokens on POST |
| CWE-307 | Brute Force (missing control) | n/a (absent) | In-memory login rate limiting |

## Vulnerable vs Secure Implementation

| Concern | `vulnerable_app.py` | `fixed_app.py` |
|---------|---------------------|----------------|
| Database access | f-string SQL concatenation | parameterized queries |
| Output | raw HTML interpolation | Jinja templates with autoescaping |
| Passwords | unsalted MD5 | PBKDF2-HMAC-SHA256, 100k iterations, 16-byte salt |
| Verification | — | `hmac.compare_digest` (constant time) |
| Secrets | hardcoded in source | environment variable + random dev fallback |
| Sessions | base64+pickle in cookie (client-trusted) | server-side signed cookie, HttpOnly/SameSite |
| File access | open any path | canonical path + base-directory allowlist |
| Command exec | `os.popen(f"...")` | strict host regex + `subprocess` arg list, no shell |
| Server exposure | `debug=True`, host `0.0.0.0` | `debug=False`, host `127.0.0.1` |
| Errors | raw exception strings | custom 404/500/429 pages, no stack traces |
| CSRF | absent | token enforced on all POST routes |
| Brute force | absent | rate limiting (in-memory, demo-grade) |
| Security headers | absent | XFO, nosniff, CSP, Referrer-Policy, Permissions-Policy, HSTS |

## Security Controls (implemented in `fixed_app.py`)

1. **SQL injection prevention** — parameterized queries for all statements.
2. **XSS prevention** — Jinja template autoescaping on all rendered output.
3. **Password security** — salted PBKDF2-HMAC-SHA256 (100k iterations) with
   constant-time verification.
4. **Secret management** — `APP_SECRET_KEY` from environment; production startup
   fails if unset; random development fallback emits a warning.
5. **Session security** — signed Flask sessions; `HttpOnly`, `SameSite=Lax`,
   configurable `Secure`; no pickle anywhere.
6. **Path traversal prevention** — `os.path.commonpath` enforced base directory.
7. **Command injection prevention** — strict host allowlist; `subprocess.run` with
   an argument list; no `shell=True`.
8. **Security headers** — `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
   `Content-Security-Policy: default-src 'self'`, `Referrer-Policy: no-referrer`,
   `Permissions-Policy`, `Strict-Transport-Security`.
9. **Error handling** — custom 404/500/429 pages; no stack traces.
10. **Input validation** — username format, password length, host format, query
    length caps; safe form parsing (no `KeyError` 500s).
11. **CSRF protection** — per-session token enforced on `POST /login`,
    `POST /register`, `POST /ping`.
12. **Brute-force mitigation** — in-memory login rate limiting (5 attempts / 300 s).

## Testing Methodology

- **Automated security regression tests (pytest, 46 tests)** covering SQL injection,
  XSS, path traversal, command injection, authentication, password verification,
  duplicate registration, unauthorized dashboard access, CSRF, rate limiting,
  security headers, malformed input and 404 handling. Negative tests send real
  attack payloads and assert they are rejected.
- **Static analysis (Bandit 1.9.4)** — run against both implementations.
- **Syntax checks** — `python -m py_compile` and `python -m compileall .`.

Run the suite:

```bash
python -m pytest tests/ -v
```

## Bandit Results

| Implementation | Result (Bandit 1.9.4) |
|---|---|
| `vulnerable_app.py` (baseline) | **13 findings — 3 High, 5 Medium, 5 Low** |
| `fixed_app.py` (fixed) | **0 issues** (2 justified `# nosec` suppressions) |

Reports: `reports/bandit_vulnerable_baseline.{html,json}` and
`reports/bandit_fixed_implementation.{html,json}`. The original evidence files
(`reports/bandit_report_vulnerable.html`, `reports/bandit_report_fixed.html`) are
preserved unmodified.

## Project Structure

```text
CodeAlpha_SecureCodingReview/
├── vulnerable_app.py            # Intentional insecure baseline (educational only)
├── fixed_app.py                 # Hardened secure implementation
├── README.md                    # This file
├── SECURITY.md                  # Security policy
├── LICENSE.txt                  # MIT license
├── requirements.txt             # Dependencies (pinned ranges)
├── .gitignore                   # Excludes DBs, caches, venv, screenshots data
├── SECURITY_AUDIT.md            # Phase 1 audit findings
├── database/                    # SQLite evidence files
├── files/                       # Download sandbox directory
├── static/
│   └── style.css                # UI stylesheet (self-hosted, CSP-compatible)
├── templates/                   # Jinja templates (autoescaped output)
│   ├── base.html                # Shared layout (navbar + footer)
│   ├── home.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   ├── search.html
│   ├── download.html
│   ├── ping.html
│   └── error.html               # 400/403/404/500/429 error pages
├── screenshots/                 # Captured screenshots of the fixed app
├── docs/
│   └── Project_Report.md        # Submission report
├── reports/
│   ├── SECURITY_REVIEW.md               # Security review report
│   ├── P3_verification_report.md        # Phase 3 verification summary
│   ├── FINAL_VERIFICATION.md            # Phase 5 final verification
│   ├── pytest_verification_results.txt  # Test run output
│   ├── bandit_vulnerable_baseline.html  # Bandit (baseline, regenerated)
│   ├── bandit_vulnerable_baseline.json
│   ├── bandit_fixed_implementation.html # Bandit (fixed, regenerated)
│   ├── bandit_fixed_implementation.json
│   ├── bandit_report_vulnerable.html    # Original evidence (unmodified)
│   └── bandit_report_fixed.html         # Original evidence (unmodified)
└── tests/
    ├── conftest.py
    ├── test_auth.py
    ├── test_command_injection.py
    ├── test_path_traversal.py
    ├── test_routes.py
    ├── test_security_headers.py
    ├── test_sql_injection.py
    └── test_xss.py
```

## Installation

Requirements: Python 3.12+ (tested on 3.14), pip.

```bash
# 1. Clone the repository
git clone https://github.com/mukul22-commits/CodeAlpha_SecureCodeReview.git
cd CodeAlpha_SecureCodingReview

# 2. (Recommended) create and activate a virtual environment
python -m venv venv
venv\Scripts\activate          # Windows
source venv/bin/activate       # macOS / Linux

# 3. Install dependencies
pip install -r requirements.txt
```

## Usage

### Run the secure implementation (recommended)

```bash
python fixed_app.py
# Open http://127.0.0.1:5000
```

The server binds `127.0.0.1:5000` with `debug=False`. Create a user by POSTing to
`/register`, then log in. Environment variables:

- `APP_SECRET_KEY` — session signing key (required in production).
- `DB_PATH` — SQLite file location (default `app_secure.db`).
- `SESSION_COOKIE_SECURE=1` — only behind HTTPS.
- `APP_ENV=production` — requires `APP_SECRET_KEY`.

### Run the vulnerable implementation (educational only)

```bash
python vulnerable_app.py
```

This binds `0.0.0.0:5000` with the debug console enabled. **Do not deploy or expose
it outside a local lab.** It is intentionally insecure so the two implementations
can be compared side by side.

### Run the tests and static analysis

```bash
python -m pytest tests/ -v
python -m bandit -r fixed_app.py
python -m bandit -r vulnerable_app.py
```

## Screenshots

Captured live from the running implementations (Microsoft Edge, headless).

### Fixed implementation (`fixed_app.py`)

| Page | Screenshot |
|------|------------|
| Home | [fixed_home.png](screenshots/fixed_home.png) |
| Login | [fixed_login.png](screenshots/fixed_login.png) |
| Register | [fixed_register.png](screenshots/fixed_register.png) |
| Search results | [fixed_search.png](screenshots/fixed_search.png) |
| Download | [fixed_download.png](screenshots/fixed_download.png) |
| Ping | [fixed_ping.png](screenshots/fixed_ping.png) |
| Custom 404 | [fixed_404.png](screenshots/fixed_404.png) |

### Vulnerable baseline (`vulnerable_app.py`)

| Page | Screenshot |
|------|------------|
| Home | [vulnerable_home.png](screenshots/vulnerable_home.png) |
| Login | [vulnerable_login.png](screenshots/vulnerable_login.png) |
| Search results | [vulnerable_search.png](screenshots/vulnerable_search.png) |
| Download | [vulnerable_download.png](screenshots/vulnerable_download.png) |
| Ping | [vulnerable_ping.png](screenshots/vulnerable_ping.png) |
| Default 404 | [vulnerable_404.png](screenshots/vulnerable_404.png) |

The authenticated dashboard page is not captured because it requires an interactive
login session; it can be viewed locally by logging in. The vulnerable baseline has no
custom 404 handler, so its 404 page is Flask's default (white) page.

## Limitations

This project is an **educational demonstration**, not a commercial security product.
Known limitations:

- The login rate limiter is **in-memory**: it is per-process and resets on restart;
  a multi-worker deployment would need a shared store (e.g., Redis).
- CSRF protection is a hand-rolled per-session token; a hardened deployment should
  use Flask-WTF.
- The session cookie `Secure` flag is only enabled via `SESSION_COOKIE_SECURE=1`;
  deployment behind TLS is the operator's responsibility.
- Passwords are hashed with PBKDF2 (appropriate for a demo); production systems
  should also enforce password policies, rotation and breach checks.
- The SQLite database files in `database/` ship with a sample PBKDF2 hash (not a
  plaintext secret); treat them as demonstration data only.
- No CI pipeline is configured in this repository.
- `vulnerable_app.py` is intentionally full of vulnerabilities — it must only run
  in an isolated local environment.

## Educational Disclaimer

`vulnerable_app.py` contains real, exploitable vulnerabilities and is provided
**exclusively for learning** secure software development and application security.
It must never be deployed, and must never be run on a machine with sensitive data
or an unprotected network connection. This project is not a product; do not treat
it as production-ready software or as a substitute for a commercial security review.

## License

MIT — see [LICENSE.txt](LICENSE.txt).
