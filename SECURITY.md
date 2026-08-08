# Security Policy

## Purpose

This repository is an educational CodeAlpha Task 3 submission demonstrating a
secure code review of a deliberately vulnerable Flask web application.

The repository contains two clearly separated implementations:

- `vulnerable_app.py` — **intentionally insecure** baseline for learning and
  comparison. It contains real, exploitable vulnerabilities.
- `fixed_app.py` — the **hardened secure implementation**.

## Usage Rules

- Do **not** deploy or expose `vulnerable_app.py`. Run it only in an isolated,
  offline-lab environment.
- Only `fixed_app.py` should be considered for any non-educational use.
- This project is not a commercial security product; it is a demonstration.

## Secure Configuration Notes

- Set `APP_SECRET_KEY` via the environment (required when `APP_ENV=production`).
- Run behind TLS and set `SESSION_COOKIE_SECURE=1` in production.
- Do not run the application as a privileged user.

## Reporting Issues

If you discover a security problem in the **fixed implementation**
(`fixed_app.py`), please open a GitHub issue and include:

- the affected route/line,
- a minimal reproduction,
- the expected vs actual behavior.

Security problems in `vulnerable_app.py` are intentional and do not need to be
reported.

## Verification

The fixed implementation is verified by:

- pytest security regression suite (46 tests) — `python -m pytest tests/ -v`
- Bandit static analysis — `python -m bandit -r fixed_app.py` (0 issues)
- Syntax checks — `python -m compileall .`

See `reports/` for evidence.

## Disclaimer

This repository is intended for learning secure software development and
application security. It is provided "as is" without warranty.
