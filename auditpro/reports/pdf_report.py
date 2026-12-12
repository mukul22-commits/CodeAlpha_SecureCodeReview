"""Pure-Python multi-page PDF 1.4 security assessment report generator (zero external dependencies)."""

from __future__ import annotations

import hashlib
import re
import textwrap
import uuid

from auditpro.evidence.storage import redact_sensitive_text
from auditpro.reports.html_report import _confined_report_path, _record_report, gather_report_context

CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _pdf_escape(text: str) -> str:
    stripped = CTRL_RE.sub("", text)
    safe = stripped.encode("latin-1", errors="replace").decode("latin-1")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_pdf_bytes(lines: list[str]) -> bytes:
    """Assemble a clean valid PDF 1.4 document with wrapped monospace/sans lines across pages."""
    lines_per_page = 48
    pages_lines = [lines[i : i + lines_per_page] for i in range(0, max(1, len(lines)), lines_per_page)]

    objects: list[bytes] = []

    def add_obj(body: bytes) -> int:
        objects.append(body)
        return len(objects)

    font_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    pages_id = add_obj(b"")  # placeholder

    page_ids: list[int] = []
    for page in pages_lines:
        stream_cmds = ["BT", "/F1 10 Tf", "50 750 Td", "14 TL"]
        for idx, line in enumerate(page):
            escaped = _pdf_escape(line)
            if idx == 0:
                stream_cmds.append(f"({escaped}) Tj")
            else:
                stream_cmds.append(f"T* ({escaped}) Tj")
        stream_cmds.append("ET")
        stream_bytes = "\n".join(stream_cmds).encode("latin-1")
        content_id = add_obj(
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("latin-1")
            + stream_bytes
            + b"\nendstream"
        )
        page_id = add_obj(
            f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 {font_id} 0 R >> >> /Contents {content_id} 0 R >>".encode("latin-1")
        )
        page_ids.append(page_id)

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[pages_id - 1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("latin-1")
    catalog_id = add_obj(f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("latin-1"))

    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for idx, obj in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{idx} 0 obj\n".encode("latin-1"))
        out.extend(obj)
        out.extend(b"\nendobj\n")

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("latin-1"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("latin-1"))
    out.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("latin-1")
    )
    return bytes(out)


def generate_pdf_report(assessment_id: str, output_dir: str, generated_by: str = "cli", db_path: str | None = None) -> dict:
    ctx = gather_report_context(assessment_id, db_path)
    a = ctx["assessment"]

    lines: list[str] = []

    def add_wrapped(text: str, width: int = 86) -> None:
        cleaned = CTRL_RE.sub("", str(text or ""))
        for para in cleaned.splitlines() or [""]:
            wrapped = textwrap.wrap(para, width=width) or [""]
            lines.extend(wrapped)

    lines.append("AUDITPRO - WEB APPLICATION SECURITY ASSESSMENT REPORT")
    lines.append("=" * 64)
    lines.append(f"1. Cover & Assessment: {a['name']} ({a['id']})")
    lines.append(f"Generated: {ctx['generated_at']}")
    lines.append(f"Testing Basis: {ctx['testing_nature']}")
    lines.append("")
    lines.append("2. Assessment Identification")
    lines.append(f"Target: {a['target_name']} | URL: {a['target_url']} | Owner: {a['target_owner']}")
    lines.append(f"Assessor: {a['assessor']} | Status: {a['authorization_status']} | Authorized By: {a['authorized_by'] or 'Pending'}")
    lines.append(f"Testing Window: {a['testing_window']} | Expires: {a['expires_at']}")
    lines.append("")
    lines.append("3. Executive Summary")
    add_wrapped(f"Total normalized findings: {len(ctx['findings'])}. Distribution -> Critical: {ctx['severity_counts']['Critical']}, High: {ctx['severity_counts']['High']}, Medium: {ctx['severity_counts']['Medium']}, Low: {ctx['severity_counts']['Low']}, Info: {ctx['severity_counts']['Informational']}.")
    lines.append("")
    lines.append("4. Scope and Authorization")
    add_wrapped(f"Permitted methods: {a['permitted_methods']}")
    for r in ctx["scope_rules"]:
        lines.append(f"  - [{r['rule_type']}] {r['pattern']} (active={'yes' if r['allow_active'] else 'no'})")
    lines.append("")
    lines.append("5. Assessment Methodology & 6. Tools and Versions")
    add_wrapped(a["methodology"])
    for j in ctx["scan_jobs"]:
        lines.append(f"  * {j['scanner']} ({j['scanner_version']}) [{j['scan_mode']}] -> {j['status']} ({j['findings_count']} hits)")
    lines.append("")
    lines.append("7. Assessment Limitations")
    add_wrapped("Automated scanner coverage does not replace full manual business-logic testing. Only verified tools listed in Section 6 executed.")
    lines.append("")
    lines.append("8-9. Risk Summary & Vulnerability Distribution")
    lines.append(f"Critical: {ctx['severity_counts']['Critical']} | High: {ctx['severity_counts']['High']} | Medium: {ctx['severity_counts']['Medium']} | Low: {ctx['severity_counts']['Low']} | Info: {ctx['severity_counts']['Informational']}")
    lines.append("")
    lines.append("10-13. Technical Findings, Evidence, Impact & Remediation")
    for f in ctx["findings"]:
        lines.append("-" * 64)
        lines.append(f"{f['id']} | {f['title']} | {f['severity']} | CVSS {f['cvss_version']}: {f['cvss_score']}")
        add_wrapped(f"Vector: {f['cvss_vector']} | CWE: {f['cwe_id']} | OWASP: {f['owasp_id']} | Status: {f['validation_status']}")
        add_wrapped(f"Location: {f['affected_location']}")
        add_wrapped(f"Description: {f['description']}")
        add_wrapped(f"Evidence (Redacted): {redact_sensitive_text(f['evidence_summary'])}")
        add_wrapped(f"Impact: {f['impact']}")
        add_wrapped(f"Remediation: {f['remediation']}")
    lines.append("")
    lines.append("14. Retest Results")
    for f in ctx["findings"]:
        lines.append(f"  - {f['id']}: validation={f['validation_status']}, retest={f['retest_status']}")
    lines.append("")
    lines.append("15. References: MITRE CWE | OWASP Top 10:2025 | OWASP API Top 10:2023 | FIRST CVSS v4.0")
    lines.append("16. Conclusion: Remediate Confirmed findings and verify via AuditPro retest workflow.")

    pdf_bytes = _build_pdf_bytes(lines)
    rep_id = f"RPT-{uuid.uuid4().hex[:8].upper()}"
    target = _confined_report_path(output_dir, assessment_id, rep_id, "pdf")
    target.write_bytes(pdf_bytes)
    digest = hashlib.sha256(pdf_bytes).hexdigest()

    _record_report(rep_id, assessment_id, "pdf", str(target), digest, generated_by, db_path)
    return {"id": rep_id, "format": "pdf", "path": str(target), "sha256_hash": digest}
