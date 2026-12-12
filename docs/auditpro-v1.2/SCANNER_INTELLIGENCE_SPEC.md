# Module 4 — Scanner Intelligence Center Specification

## 1. Architecture & Real Availability Source
`GET /api/v12/scanners` (`server/v12_intelligence.ts::buildScannerIntelligence`, `src/components/ScannerIntelligenceView.tsx`) combines live Python runtime diagnostics (`python3 secureaudit.py doctor`) with persisted SQLite `scan_jobs` telemetry.

## 2. Scanner Lifecycle & Availability States
Every engine and job is categorized accurately without pretending unconfigured scanners are operational:
- **Built-In Engines (`installed: true, configured: true`)**:
  - `AuditPro-AST-SAST`: Python 3.11 AST analyzer active without external binaries.
  - `AuditPro-Passive-HTTP`: IP-pinned, SSRF-safe HTTP inspector with redirects disabled.
  - `AuditPro-Manifest-Parser`: Deterministic `package.json` & `requirements.txt` inventory parser.
- **External CLI Scanners (`bandit`, `semgrep`, `pip-audit`, `gitleaks`, `trivy`, `checkov`, `zaproxy`)**:
  - Dynamically resolved via `shutil.which()` inside `doctor`. In the current container runtime, all 7 report `installed: false` (`Tool Unavailable`).
- **Job Execution Phases**:
  - `queued` → `Scan Requested`
  - `running` → `Scan Running`
  - `completed_clean` / `completed_with_findings` → `Scan Completed`
  - `failed` → `Scan Failed`
  - `unavailable` → `Tool Unavailable`

## 3. Verified Metrics & Scan-to-Scan Comparison
- **Execution Duration**: Computed strictly from `finished_at - started_at` when both valid ISO timestamps exist (`null` / displayed as `N/A` otherwise).
- **Success Rate**: `succeededJobs / executedJobs * 100` across `completed_*` and `failed` jobs (`null` / `N/A` when `executedJobs === 0`, preventing division-by-zero or misleading `100%` when only `unavailable` stubs exist).
- **Diagnostics Panel**: Surfaces `failed`, `unavailable`, and warning notes from `summary_json.note` / `error_message`.
- **Scan-to-Scan Comparison**: Side-by-side comparison of any two historical scan jobs showing scanner engine, phase, findings count delta, duration, and target.
