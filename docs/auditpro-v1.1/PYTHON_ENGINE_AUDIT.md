# AuditPro v1.1 — Python Security Engine Audit

- **Primary Files Audited:** `secureaudit.py`, `auditpro/cli.py`, `auditpro/database.py`, `auditpro/core/*.py`, `auditpro/scanners/*.py`, `auditpro/reports/*.py`

---

## 1. CLI & Subprocess Hygiene
- `auditpro/cli.py` exposes strongly typed `argparse` subcommands: `doctor`, `validate-scope`, `sast`, `dependencies`, `scan`, `findings list`, `findings create`, `findings import-bandit`, and `report`.
- All external subprocess adapters (`bandit.py`, `semgrep.py`, `gitleaks.py`, `trivy.py`, `dependency_audit.py`) execute with `shell=False` and bounded timeouts.
- Added pre-insert `assessment` existence checks in `findings create` and `findings import-bandit` (returning structured JSON errors and exit code `2` rather than uncaught SQLite integrity tracebacks).

---

## 2. Scanner Parser & Resource Hardening (V11-08)

| Module | Hardening Applied |
|---|---|
| `auditpro/scanners/base.py` | `MAX_SCANNER_JSON_BYTES = 10 * 1024 * 1024` (`safe_json_loads`), `sanitize_artifact_id()` (`^[A-Za-z0-9._-]+$`) for raw evidence filenames, and expected root JSON type enforcement (`dict` / `list`). |
| `auditpro/scanners/builtin_sast.py` | Added `MAX_SOURCE_FILE_BYTES = 1 MiB` and `MAX_FILES_SCANNED = 2000` caps, `os.walk(..., followlinks=False)`, symlink skipping (`file_path.is_symlink()`), and directory exclusions (`.git`, `node_modules`, `dist`, `evidence`). |
| `auditpro/scanners/bandit.py`, `semgrep.py`, `gitleaks.py`, `trivy.py` | Upgraded raw JSON parsing to `safe_json_loads`, defensive `isinstance(..., dict)` checks on malformed scanner items, sanitized evidence file paths, and truthful `unavailable` recording when binaries are absent. |
| `auditpro/scanners/dependency_audit.py` | `MAX_MANIFEST_BYTES = 2 MiB`, symlink skipping before reading `package.json`/`requirements.txt`, and `safe_json_loads` on `pip-audit` output without inventing CVEs when `pip-audit` is missing. |

---

## 3. Built-In AST SAST Self-Check Results

Running `run_builtin_sast` against AuditPro's own Python codebase and preserved lab targets:
- `auditpro/`: **0 findings**
- `lab/fixed_app.py`: **0 findings**
- `lab/vulnerable_app.py`: **7 findings** (confirming rule sensitivity on intentional educational vulnerabilities such as `subprocess(..., shell=True)`, raw SQL string formatting, `render_template_string`, and hardcoded educational keys).
