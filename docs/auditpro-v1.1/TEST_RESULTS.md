# AuditPro v1.1 — Automated Verification & Test Results

- **Execution Timestamp:** 2026-12-12
- **Environment:** Linux (`Linux-4.19.0-gvisor-x86_64-with-glibc2.36`), Python `3.11.2`, Node.js `v22.23.5`, npm `10.9.9`

---

## 1. Python Unit & Integration Suite (`python3 -m unittest discover -s tests -v`)

- **Total Executed:** 16 tests
- **Passed:** 16 | **Failed:** 0 | **Skipped:** 0 | **Elapsed:** `0.915s`

| Test Suite | Tests | Verified Scope |
|---|---|---|
| `tests/unit/test_cvss_cwe.py` | 4 | 9/9 official FIRST CVSS v4.0 vectors (`10.0, 9.3, 5.1, 7.1, 1.0, 8.1, 8.9, 8.0, 0.0`), zero-impact `0.0` Informational rule, strict CVSS v4.0 validation (rejecting CVSS 3.1/invalid metrics), CWE → OWASP 2025 mapping |
| `tests/unit/test_scope_ssrf.py` | 5 | Draft/expired rejection, URL domain-confusion & port-mismatch blocking, obfuscated IP (`0x7f.0.0.1`, `0177.0.0.1`, `2130706433`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`), DNS rebinding blocking, non-redirecting pinned DAST HTTP probe, local lab opt-in |
| `tests/unit/test_scanners_findings.py` | 4 | Built-in AST SAST (`lab/vulnerable_app.py` detections vs clean `lab/fixed_app.py`), Bandit baseline JSON parsing (`13` findings), Semgrep/Gitleaks parsers, deduplication & transition history |
| `tests/integration/test_evidence_reports.py` | 3 | Secret redaction (Bearer/Basic/Cookie/JWT), `.png`/`.jpg` magic bytes, symlink/traversal rejection, SHA-256 tamper verification, HTML attribute escaping & PDF/JSON report confinement, CLI `findings create` + `findings import-bandit` |

---

## 2. Node HTTP, Auth, RBAC & CVSS 4.0 Suite (`node --test tests/integration/test_node_security.mjs`)

- **Total Executed:** 5 integration tests against live Express 5 production server on ephemeral port & isolated SQLite database
- **Passed:** 5 | **Failed:** 0 | **Elapsed:** `2.340s`

1. **Test 1:** Unauthenticated requests to `/api/assessments`, `/api/findings`, `/api/evidence`, `/api/audit-logs`, `/api/users` return `401` with `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`.
2. **Test 2:** 5 concurrent `POST /api/auth/setup-admin` requests allow strictly 1 `201` winner and reject 4 rivals with `409 Conflict`.
3. **Test 3:** RBAC enforcement (`Viewer` blocked on `POST /api/findings` with `403`, `Viewer` audit log IPs `[MASKED]`, `Tester` blocked on `POST /api/assessments/:id/authorize` with `403`, role change via `PATCH /api/users/:username/role` immediately revokes stale `Viewer` token -> `401`).
4. **Test 4:** Rejects CVSS 3.1 vector with `400`; creates manual finding with CVSS 4.0 vector yielding exact score `9.3` (`Critical`, `201`); imports Bandit baseline (`13` findings, `200`) without `python3 -c`; returns `404` on nonexistent `assessment_id`; uploads -> verifies -> downloads -> deletes evidence; returns sanitized `400` on malformed JSON without stack trace.
5. **Test 5:** Rotating spoofed `X-Forwarded-For` headers during failed login attempts still hits `429 Too Many Requests`.

---

## 3. Build, Static Type Check, Python Compilation & Internal AST SAST

| Check | Result | Notes |
|---|---|---|
| `python3 -m compileall -q auditpro lab secureaudit.py tests` | **Pass** | Exit code `0` |
| `npm run lint` (`tsc --noEmit`) | **Pass** | 0 TypeScript errors |
| `npm run build` (`tsc --noEmit && vite build`) | **Pass** | Production bundle emitted cleanly to `dist/` |
| Built-in AST SAST (`auditpro` & `lab/fixed_app.py`) | **Pass (`0` hits)** | `lab/vulnerable_app.py` yielded `7` expected demo findings |
| `bun audit` | **Pass** | `212` npm packages checked, `0` vulnerabilities found |
| External CLI scanners (`bandit`, `semgrep`, `pip-audit`, `gitleaks`, `trivy`, `checkov`, `zaproxy`) | **Unavailable** | Not installed in runtime container (`python3 secureaudit.py doctor`) |
