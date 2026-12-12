# AuditPro v1.1 — Evidence Vault & File Storage Security Audit

- **Primary Files Audited:** `auditpro/evidence/storage.py`, `auditpro/reports/html_report.py`, `auditpro/reports/pdf_report.py`, `server.ts`, `src/components/ApiEvidenceReportsView.tsx`, `tests/integration/test_evidence_reports.py`

---

## 1. Storage Isolation & Integrity Controls (V11-05)

### Path Traversal & Symlink Protection
- **Python (`auditpro/evidence/storage.py`):**
  - `store_evidence_bytes()` enforces `MAX_EVIDENCE_BYTES = 5 * 1024 * 1024` (5 MiB), sanitizes filenames via `os.path.basename` + regex (`^[A-Za-z0-9._-]+$`), strips leading dots so dotfiles cannot be created, rejects symlinks on destination paths, writes with restrictive `0o600` permissions, and computes SHA-256 digests on the final redacted/validated bytes.
  - `verify_evidence_integrity()` re-verifies that `stored_path` resolves strictly within `EVIDENCE_ROOT` (`Path.is_relative_to`) and is a regular non-symlink file before recomputing SHA-256.
- **Express (`server.ts`):**
  - Shared `resolveConfinedNonSymlink(rootDir, targetPath)` checks `fs.lstatSync`, walks path components with `realpathSync` confinement against `rootDir`, and rejects symlinks/escapes prior to returning files on:
    - `GET /api/evidence/:id/verify`
    - `GET /api/evidence/:id/download`
    - `DELETE /api/evidence/:id`
    - `GET /api/reports/:id/download`

### Content & Polyglot Guardrails
- **Allowed extensions:** `.txt`, `.log`, `.json`, `.csv`, `.md`, `.http`, `.png`, `.jpg`, `.jpeg`.
- **Binary Image Validation:** `.png` requires exact PNG magic header (`\x89PNG\r\n\x1a\n`); `.jpg`/`.jpeg` requires JPEG SOI header (`\xff\xd8\xff`).
- **Text Validation:** Text extensions reject embedded NUL (`\x00`) bytes and apply `redact_secrets()`.

### Secret Redaction Coverage
`redact_secrets()` masks:
- `Authorization: Bearer ...` and `Authorization: Basic ...` headers
- `Cookie` / `Set-Cookie` session values
- Inline JWTs (`eyJ...`)
- `password=...`, `secret=...`, `token=...`, `api_key=...` query/JSON pairs
- AWS Access Key IDs (`AKIA...`) and generic `ghp_`/`sk-`/`xox...` credentials

*Residual Note:* Automated regex redaction is defense-in-depth and does not replace human review before exporting evidence externally.

### Report Generation Isolation
- `html_report.py` and `pdf_report.py` enforce `_confined_report_path()` inside `REPORTS_ROOT`, strip ASCII control characters from dynamic strings, escape all HTML text and attribute values via `html.escape(..., quote=True)`, and force `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff` on download.
