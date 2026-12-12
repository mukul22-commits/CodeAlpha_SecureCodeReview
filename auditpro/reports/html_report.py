"""Self-contained 16-section HTML and JSON security assessment report generator."""

from __future__ import annotations

import hashlib
import html
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from auditpro.database import get_connection
from auditpro.evidence.storage import redact_sensitive_text, sanitize_filename

CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _clean_text(value: object) -> str:
    return CTRL_CHARS_RE.sub("", str(value or ""))


def _confined_report_path(output_dir: str, assessment_id: str, rep_id: str, ext: str) -> Path:
    out = Path(output_dir).resolve()
    if out.is_symlink():
        raise ValueError("Report output directory cannot be a symlink")
    out.mkdir(parents=True, exist_ok=True)
    safe_aid = sanitize_filename(assessment_id)
    target = (out / f"auditpro_report_{safe_aid}_{rep_id}.{ext}").resolve()
    if not target.is_relative_to(out):
        raise ValueError("Path traversal detected in report output path")
    return target


def gather_report_context(assessment_id: str, db_path: str | None = None) -> dict:
    conn = get_connection(db_path)
    try:
        assessment = conn.execute("SELECT * FROM assessments WHERE id = ?", (assessment_id,)).fetchone()
        if not assessment:
            raise ValueError(f"Assessment '{assessment_id}' not found")
        scope_rules = [dict(r) for r in conn.execute("SELECT * FROM scope_rules WHERE assessment_id = ?", (assessment_id,)).fetchall()]
        findings = [dict(r) for r in conn.execute("SELECT * FROM findings WHERE assessment_id = ? ORDER BY cvss_score DESC", (assessment_id,)).fetchall()]
        scan_jobs = [dict(r) for r in conn.execute("SELECT * FROM scan_jobs WHERE assessment_id = ? ORDER BY started_at DESC", (assessment_id,)).fetchall()]
        evidence = [dict(r) for r in conn.execute("SELECT * FROM evidence_items WHERE assessment_id = ?", (assessment_id,)).fetchall()]
    finally:
        conn.close()

    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    status_counts: dict[str, int] = {}
    for f in findings:
        sev = f["severity"]
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        st = f["validation_status"]
        status_counts[st] = status_counts.get(st, 0) + 1

    has_manual = any(f["validation_status"] in ("Confirmed", "Fixed", "Retested", "False Positive", "Accepted Risk") for f in findings)
    has_auto = len(scan_jobs) > 0
    if has_manual and has_auto:
        testing_nature = "Automated Scanner Checks + Manual Analyst Validation"
    elif has_manual:
        testing_nature = "Manual Analyst Validation Only"
    elif has_auto:
        testing_nature = "Automated Scanner Execution Only (Manual Validation Pending)"
    else:
        testing_nature = "Incomplete Assessment (No Executed Scans Recorded)"

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "assessment": dict(assessment),
        "scope_rules": scope_rules,
        "findings": findings,
        "scan_jobs": scan_jobs,
        "evidence": evidence,
        "severity_counts": severity_counts,
        "status_counts": status_counts,
        "testing_nature": testing_nature,
    }


def generate_json_report(assessment_id: str, output_dir: str, generated_by: str = "cli", db_path: str | None = None) -> dict:
    ctx = gather_report_context(assessment_id, db_path)
    for f in ctx["findings"]:
        f["evidence_summary"] = redact_sensitive_text(_clean_text(f["evidence_summary"]))

    rep_id = f"RPT-{uuid.uuid4().hex[:8].upper()}"
    target = _confined_report_path(output_dir, assessment_id, rep_id, "json")
    content = json.dumps(ctx, indent=2)
    target.write_text(content, encoding="utf-8")
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()

    _record_report(rep_id, assessment_id, "json", str(target), digest, generated_by, db_path)
    return {"id": rep_id, "format": "json", "path": str(target), "sha256_hash": digest}


def generate_html_report(assessment_id: str, output_dir: str, generated_by: str = "cli", db_path: str | None = None) -> dict:
    ctx = gather_report_context(assessment_id, db_path)
    a = ctx["assessment"]

    def esc(val: object) -> str:
        return html.escape(_clean_text(val), quote=True)

    finding_blocks = []
    for f in ctx["findings"]:
        redacted_ev = redact_sensitive_text(_clean_text(f["evidence_summary"]))
        finding_blocks.append(f"""
        <div class="finding">
          <h3>{esc(f['id'])}: {esc(f['title'])}</h3>
          <p class="meta">Severity: <strong>{esc(f['severity'])}</strong> &middot;
            CVSS {esc(f['cvss_version'])} Score: <strong>{esc(f['cvss_score'])}</strong>
            (<code>{esc(f['cvss_vector'])}</code>) &middot;
            CWE: {esc(f['cwe_id'])} &middot; OWASP: {esc(f['owasp_id'])} ({esc(f['owasp_name'])}) &middot;
            Status: <strong>{esc(f['validation_status'])}</strong></p>
          <p><strong>Affected Location:</strong> <code>{esc(f['affected_location'])}</code></p>
          <p><strong>Description:</strong> {esc(f['description'])}</p>
          <p><strong>Evidence (Redacted):</strong></p>
          <pre>{html.escape(redacted_ev, quote=True)}</pre>
          <p><strong>Impact:</strong> {esc(f['impact'])}</p>
          <p><strong>Reproduction Info:</strong> {esc(f['reproduction_steps'] or 'Documented in assessment workspace.')}</p>
          <p><strong>Remediation:</strong> {esc(f['remediation'])}</p>
        </div>
        """)

    tools_rows = "".join(
        f"<tr><td>{esc(j['scanner'])}</td><td>{esc(j['scanner_version'])}</td><td>{esc(j['scan_mode'])}</td><td>{esc(j['status'])}</td><td>{j['findings_count']}</td></tr>"
        for j in ctx["scan_jobs"]
    ) or "<tr><td colspan='5'>No scan executions recorded.</td></tr>"

    scope_rows = "".join(
        f"<tr><td>{esc(r['rule_type'])}</td><td><code>{esc(r['pattern'])}</code></td><td>{'Yes' if r['allow_active'] else 'No (Passive Only)'}</td></tr>"
        for r in ctx["scope_rules"]
    ) or "<tr><td colspan='3'>No scope rules defined.</td></tr>"

    retest_rows = "".join(
        f"<tr><td>{esc(f['id'])}</td><td>{esc(f['title'])}</td><td>{esc(f['validation_status'])}</td><td>{esc(f['retest_status'])}</td></tr>"
        for f in ctx["findings"]
    ) or "<tr><td colspan='4'>No findings recorded.</td></tr>"

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AuditPro Security Assessment Report - {esc(a['name'])}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; max-width: 980px; margin: 40px auto; padding: 0 24px; line-height: 1.6; }}
  h1, h2, h3 {{ color: #0f172a; }}
  .cover {{ border-bottom: 2px solid #0284c7; padding-bottom: 24px; margin-bottom: 32px; }}
  .section {{ margin: 28px 0; }}
  table {{ width: 100%; border-collapse: collapse; margin: 12px 0; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; font-size: 14px; }}
  th {{ background: #f1f5f9; }}
  pre {{ background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 13px; }}
  .finding {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 16px; margin-bottom: 18px; }}
  .meta {{ color: #475569; font-size: 14px; }}
  code {{ background: #f1f5f9; padding: 2px 5px; border-radius: 4px; }}
</style>
</head>
<body>
  <div class="cover">
    <p><strong>AUDITPRO SECURITY ASSESSMENT REPORT</strong></p>
    <h1>1. {esc(a['name'])}</h1>
    <p>Generated: {esc(ctx['generated_at'])} &middot; Testing Basis: <strong>{esc(ctx['testing_nature'])}</strong></p>
  </div>

  <div class="section">
    <h2>2. Assessment Identification</h2>
    <table>
      <tr><th>Assessment ID</th><td>{esc(a['id'])}</td><th>Target</th><td>{esc(a['target_name'])} ({esc(a['target_url'])})</td></tr>
      <tr><th>Target Owner</th><td>{esc(a['target_owner'])}</td><th>Assessor</th><td>{esc(a['assessor'])}</td></tr>
      <tr><th>Authorization Status</th><td>{esc(a['authorization_status'])}</td><th>Authorized By</th><td>{esc(a['authorized_by'] or 'Pending')}</td></tr>
      <tr><th>Testing Window</th><td>{esc(a['testing_window'])}</td><th>Expiration</th><td>{esc(a['expires_at'])}</td></tr>
    </table>
  </div>

  <div class="section">
    <h2>3. Executive Summary</h2>
    <p>This security assessment evaluated <strong>{esc(a['target_name'])}</strong> using {esc(ctx['testing_nature'])}.
    A total of <strong>{len(ctx['findings'])}</strong> normalized findings were cataloged across the authorized scope.</p>
  </div>

  <div class="section">
    <h2>4. Scope and Authorization</h2>
    <p>Permitted methods: {esc(a['permitted_methods'])}</p>
    <table><tr><th>Rule Type</th><th>Pattern</th><th>Active Scan Approved</th></tr>{scope_rows}</table>
  </div>

  <div class="section">
    <h2>5. Assessment Methodology</h2>
    <p>{esc(a['methodology'])}</p>
  </div>

  <div class="section">
    <h2>6. Tools and Versions</h2>
    <table><tr><th>Scanner</th><th>Version</th><th>Mode</th><th>Execution Status</th><th>Raw Hits</th></tr>{tools_rows}</table>
  </div>

  <div class="section">
    <h2>7. Assessment Limitations</h2>
    <p>Testing reflects only the authorized scope and installed tools recorded in Section 6. Automated scans alone do not prove the absence of business-logic or authorization vulnerabilities; manual analyst review is required before marking an engagement complete.</p>
  </div>

  <div class="section">
    <h2>8. Risk Summary &amp; 9. Vulnerability Distribution</h2>
    <table>
      <tr><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Informational</th></tr>
      <tr><td>{ctx['severity_counts']['Critical']}</td><td>{ctx['severity_counts']['High']}</td><td>{ctx['severity_counts']['Medium']}</td><td>{ctx['severity_counts']['Low']}</td><td>{ctx['severity_counts']['Informational']}</td></tr>
    </table>
  </div>

  <div class="section">
    <h2>10–13. Technical Findings, Evidence, Impact &amp; Remediation</h2>
    {"".join(finding_blocks) or "<p>No technical findings recorded in this assessment.</p>"}
  </div>

  <div class="section">
    <h2>14. Retest Results</h2>
    <table><tr><th>Finding ID</th><th>Title</th><th>Validation Status</th><th>Retest Status</th></tr>{retest_rows}</table>
  </div>

  <div class="section">
    <h2>15. References</h2>
    <ul>
      <li>MITRE CWE &mdash; https://cwe.mitre.org/</li>
      <li>OWASP Top 10:2025 &mdash; https://owasp.org/Top10/</li>
      <li>OWASP API Security Top 10:2023 &mdash; https://owasp.org/API-Security/</li>
      <li>FIRST CVSS v4.0 Specification &mdash; https://www.first.org/cvss/v4.0/</li>
    </ul>
  </div>

  <div class="section">
    <h2>16. Final Assessment Conclusion</h2>
    <p>Testing status: <strong>{esc(ctx['testing_nature'])}</strong>. All Confirmed and Remediation Required findings should be remediated and verified through the AuditPro retest workflow before production sign-off.</p>
  </div>
</body>
</html>
"""
    rep_id = f"RPT-{uuid.uuid4().hex[:8].upper()}"
    target = _confined_report_path(output_dir, assessment_id, rep_id, "html")
    target.write_text(html_doc, encoding="utf-8")
    digest = hashlib.sha256(html_doc.encode("utf-8")).hexdigest()

    _record_report(rep_id, assessment_id, "html", str(target), digest, generated_by, db_path)
    return {"id": rep_id, "format": "html", "path": str(target), "sha256_hash": digest}


def _record_report(
    rep_id: str,
    assessment_id: str,
    fmt: str,
    file_path: str,
    sha256_hash: str,
    generated_by: str,
    db_path: str | None = None,
) -> None:
    now = datetime.now(timezone.utc).isoformat()
    conn = get_connection(db_path)
    try:
        conn.execute(
            """
            INSERT INTO reports (id, assessment_id, format, file_path, sha256_hash, generated_by, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (rep_id, assessment_id, fmt, file_path, sha256_hash, generated_by, now),
        )
        conn.commit()
    finally:
        conn.close()
