"""SENTINELSEC self-contained multi-type HTML and JSON security assessment report generator."""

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

VALID_REPORT_TYPES = {
    "executive": "Executive Security Report",
    "technical": "Technical Assessment Report",
    "vulnerability": "Vulnerability Report",
    "remediation": "Remediation Report",
    "evidence": "Evidence Report",
    "comparison": "Assessment Comparison Report",
}

CLOSED_STATUSES = {"Fixed", "Retested", "False Positive", "Accepted Risk"}


def _clean_text(value: object) -> str:
    return CTRL_CHARS_RE.sub("", str(value or ""))


def _confined_report_path(output_dir: str, assessment_id: str, rep_id: str, ext: str) -> Path:
    out = Path(output_dir).resolve()
    if out.is_symlink():
        raise ValueError("Report output directory cannot be a symlink")
    out.mkdir(parents=True, exist_ok=True)
    safe_aid = sanitize_filename(assessment_id)
    target = (out / f"sentinelsec_report_{safe_aid}_{rep_id}.{ext}").resolve()
    if not target.is_relative_to(out):
        raise ValueError("Path traversal detected in report output path")
    return target


def _normalize_report_type(report_type: str | None) -> str:
    key = (report_type or "technical").strip().lower()
    if key not in VALID_REPORT_TYPES:
        raise ValueError(f"Unsupported report_type '{report_type}'. Must be one of: {', '.join(VALID_REPORT_TYPES)}")
    return key


def gather_report_context(
    assessment_id: str,
    db_path: str | None = None,
    report_type: str = "technical",
    compare_assessment_id: str | None = None,
) -> dict:
    norm_type = _normalize_report_type(report_type)
    conn = get_connection(db_path)
    try:
        assessment = conn.execute("SELECT * FROM assessments WHERE id = ?", (assessment_id,)).fetchone()
        if not assessment:
            raise ValueError(f"Assessment '{assessment_id}' not found")
        scope_rules = [dict(r) for r in conn.execute("SELECT * FROM scope_rules WHERE assessment_id = ?", (assessment_id,)).fetchall()]
        findings = [dict(r) for r in conn.execute("SELECT * FROM findings WHERE assessment_id = ? ORDER BY cvss_score DESC", (assessment_id,)).fetchall()]
        scan_jobs = [dict(r) for r in conn.execute("SELECT * FROM scan_jobs WHERE assessment_id = ? ORDER BY started_at DESC", (assessment_id,)).fetchall()]
        evidence = [dict(r) for r in conn.execute("SELECT * FROM evidence_items WHERE assessment_id = ?", (assessment_id,)).fetchall()]
        api_endpoints = [dict(r) for r in conn.execute("SELECT * FROM api_endpoints WHERE assessment_id = ?", (assessment_id,)).fetchall()]
        dependencies = [dict(r) for r in conn.execute("SELECT * FROM dependencies WHERE assessment_id = ?", (assessment_id,)).fetchall()]

        compare_context = None
        if compare_assessment_id and compare_assessment_id != assessment_id:
            comp_asm = conn.execute("SELECT * FROM assessments WHERE id = ?", (compare_assessment_id,)).fetchone()
            if not comp_asm:
                raise ValueError(f"Comparison assessment '{compare_assessment_id}' not found")
            comp_findings = [
                dict(r)
                for r in conn.execute("SELECT * FROM findings WHERE assessment_id = ? ORDER BY cvss_score DESC", (compare_assessment_id,)).fetchall()
            ]
            compare_context = {
                "assessment": dict(comp_asm),
                "total_findings": len(comp_findings),
                "open_findings": sum(1 for f in comp_findings if f["validation_status"] not in CLOSED_STATUSES),
                "fixed_findings": sum(1 for f in comp_findings if f["validation_status"] in ("Fixed", "Retested")),
            }
    finally:
        conn.close()

    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0, "Unknown": 0}
    status_counts: dict[str, int] = {}
    owasp_web_counts: dict[str, int] = {}
    owasp_api_counts: dict[str, int] = {}
    cwe_counts: dict[str, int] = {}

    open_scores: list[float] = []
    all_scores: list[float] = []

    for f in findings:
        sev = f["severity"] if f["severity"] in severity_counts else "Unknown"
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        st = f["validation_status"]
        status_counts[st] = status_counts.get(st, 0) + 1
        all_scores.append(float(f["cvss_score"] or 0.0))
        if st not in CLOSED_STATUSES:
            open_scores.append(float(f["cvss_score"] or 0.0))

        owasp_label = f"{f.get('owasp_id', 'Unmapped')} — {f.get('owasp_name', 'Unclassified')}".strip()
        if str(f.get("owasp_id", "")).startswith("API"):
            owasp_api_counts[owasp_label] = owasp_api_counts.get(owasp_label, 0) + 1
        else:
            owasp_web_counts[owasp_label] = owasp_web_counts.get(owasp_label, 0) + 1

        cwe_label = f"{f.get('cwe_id', 'Unknown')} ({f.get('cwe_name', '')})"
        cwe_counts[cwe_label] = cwe_counts.get(cwe_label, 0) + 1

    has_manual = any(f["validation_status"] in ("Confirmed", "Fixed", "Retested", "False Positive", "Accepted Risk") for f in findings)
    has_auto = len(scan_jobs) > 0
    if has_manual and has_auto:
        testing_nature = "Automated Scanner Checks + Manual Analyst Validation"
    elif has_manual:
        testing_nature = "Manual Analyst Validation Only"
    elif has_auto:
        testing_nature = "Automated Scanner Execution Only (Manual Validation Pending)"
    else:
        testing_nature = "Insufficient Verified Data (No Executed Scans or Manual Findings Recorded)"

    total_findings = len(findings)
    fixed_count = sum(1 for f in findings if f["validation_status"] in ("Fixed", "Retested"))
    remediation_rate = round((fixed_count / total_findings) * 100) if total_findings > 0 else None
    mean_open_cvss = round(sum(open_scores) / len(open_scores), 1) if open_scores else None
    max_cvss = round(max(all_scores), 1) if all_scores else None

    unavailable_disclosures = [
        "FIRST EPSS Exploit Prediction Scores: Unavailable (no external FIRST EPSS feed configured).",
        "CISA KEV Catalog Membership: Unavailable (no external CISA KEV catalog integration configured).",
        "Public Exploit Intelligence Feeds: Unavailable (offline analysis workspace).",
    ]
    if not assessment["asset_criticality"]:
        unavailable_disclosures.append("Asset Criticality Classification: Not Configured on target assessment record.")
    if not assessment["exposure_context"]:
        unavailable_disclosures.append("Network Exposure Context: Not Configured on target assessment record.")
    unavail_scans = [j["scanner"] for j in scan_jobs if j["status"] == "unavailable"]
    if unavail_scans:
        unavailable_disclosures.append(
            f"Scanner Binaries Not Installed During Assessment Window: {', '.join(sorted(set(unavail_scans)))}."
        )
    if not compare_context:
        unavailable_disclosures.append("Historical Baseline Comparison: No Historical Comparison baseline selected.")

    is_lab = str(assessment["id"]).startswith("ASM-LAB-") or assessment["exposure_context"] == "Isolated Lab"

    return {
        "platform": "SENTINELSEC",
        "tagline": "Intelligent Application Security. Evidence-Driven Decisions.",
        "report_type": norm_type,
        "report_type_label": VALID_REPORT_TYPES[norm_type],
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "reporting_period": {
            "start": assessment["created_at"],
            "end": datetime.now(timezone.utc).isoformat(),
        },
        "is_lab_reference": is_lab,
        "assessment": dict(assessment),
        "scope_rules": scope_rules,
        "findings": findings,
        "scan_jobs": scan_jobs,
        "evidence": evidence,
        "api_endpoints": api_endpoints,
        "dependencies": dependencies,
        "severity_counts": severity_counts,
        "status_counts": status_counts,
        "owasp_web_counts": owasp_web_counts,
        "owasp_api_counts": owasp_api_counts,
        "cwe_counts": cwe_counts,
        "metrics": {
            "total_findings": total_findings,
            "open_findings": len(open_scores),
            "fixed_findings": fixed_count,
            "remediation_rate_pct": remediation_rate,
            "mean_open_cvss": mean_open_cvss,
            "max_cvss": max_cvss,
        },
        "data_sources": [
            "SQLite assessments & scope_rules tables (authorized engagement metadata)",
            "SQLite findings & finding_history tables (FIRST CVSS v4.0 validated records)",
            "SQLite scan_jobs & dependencies tables (recorded tool execution provenance)",
            "SQLite evidence_items & SHA-256 vault manifests (redacted on export)",
        ],
        "calculation_methodology": (
            "Severity and base scores are deterministically computed server-side using the FIRST CVSS v4.0 "
            "MacroVector and severity-distance specification. Remediation rate equals (Fixed + Retested findings) / "
            "Total Findings when findings > 0; otherwise reported as Insufficient Verified Data."
        ),
        "testing_nature": testing_nature,
        "compare_context": compare_context,
        "unavailable_disclosures": unavailable_disclosures,
    }


def generate_json_report(
    assessment_id: str,
    output_dir: str,
    generated_by: str = "cli",
    db_path: str | None = None,
    report_type: str = "technical",
    compare_assessment_id: str | None = None,
) -> dict:
    ctx = gather_report_context(assessment_id, db_path, report_type=report_type, compare_assessment_id=compare_assessment_id)
    for f in ctx["findings"]:
        f["evidence_summary"] = redact_sensitive_text(_clean_text(f["evidence_summary"]))

    rep_id = f"RPT-{uuid.uuid4().hex[:8].upper()}"
    target = _confined_report_path(output_dir, assessment_id, rep_id, "json")
    content = json.dumps(ctx, indent=2)
    target.write_text(content, encoding="utf-8")
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()

    _record_report(rep_id, assessment_id, "json", str(target), digest, generated_by, db_path, report_type=ctx["report_type"])
    return {"id": rep_id, "format": "json", "report_type": ctx["report_type"], "path": str(target), "sha256_hash": digest}


def generate_html_report(
    assessment_id: str,
    output_dir: str,
    generated_by: str = "cli",
    db_path: str | None = None,
    report_type: str = "technical",
    compare_assessment_id: str | None = None,
) -> dict:
    ctx = gather_report_context(assessment_id, db_path, report_type=report_type, compare_assessment_id=compare_assessment_id)
    a = ctx["assessment"]
    rtype = ctx["report_type"]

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
        f"<tr><td>{esc(f['id'])}</td><td>{esc(f['title'])}</td><td>{esc(f['validation_status'])}</td><td>{esc(f['assigned_to'] or 'Unassigned')}</td><td>{esc(f['due_date'] or 'Not Set')}</td><td>{esc(f['retest_status'])}</td></tr>"
        for f in ctx["findings"]
    ) or "<tr><td colspan='6'>No findings recorded.</td></tr>"

    evidence_rows = "".join(
        f"<tr><td>{esc(ev['id'])}</td><td>{esc(ev['title'])}</td><td><code>{esc(ev['filename'])}</code></td><td><code>{esc(ev['sha256_hash'])}</code></td><td><pre>{esc(ev['redacted_preview'])}</pre></td></tr>"
        for ev in ctx["evidence"]
    ) or "<tr><td colspan='5'>No evidence artifacts stored in vault.</td></tr>"

    unavailable_items = "".join(f"<li>{esc(item)}</li>" for item in ctx["unavailable_disclosures"])
    source_items = "".join(f"<li>{esc(item)}</li>" for item in ctx["data_sources"])

    m = ctx["metrics"]
    rem_rate_str = f"{m['remediation_rate_pct']}%" if m["remediation_rate_pct"] is not None else "Insufficient Verified Data"
    mean_cvss_str = f"{m['mean_open_cvss']}" if m["mean_open_cvss"] is not None else "No Data"
    max_cvss_str = f"{m['max_cvss']}" if m["max_cvss"] is not None else "No Data"

    compare_html = ""
    if ctx["compare_context"]:
        cc = ctx["compare_context"]
        ca = cc["assessment"]
        compare_html = f"""
        <div class="section">
          <h2>Comparison Baseline ({esc(ca['id'])})</h2>
          <table>
            <tr><th>Metric</th><th>Current ({esc(a['id'])})</th><th>Comparison ({esc(ca['id'])})</th><th>Delta</th></tr>
            <tr><td>Total Findings</td><td>{m['total_findings']}</td><td>{cc['total_findings']}</td><td>{m['total_findings'] - cc['total_findings']}</td></tr>
            <tr><td>Open Findings</td><td>{m['open_findings']}</td><td>{cc['open_findings']}</td><td>{m['open_findings'] - cc['open_findings']}</td></tr>
            <tr><td>Fixed / Retested</td><td>{m['fixed_findings']}</td><td>{cc['fixed_findings']}</td><td>{m['fixed_findings'] - cc['fixed_findings']}</td></tr>
          </table>
        </div>
        """
    elif rtype == "comparison":
        compare_html = "<div class='section'><h2>Comparison Baseline</h2><p>No Historical Comparison baseline assessment selected.</p></div>"

    lab_banner = (
        "<p class='notice'><strong>PROVENANCE NOTICE:</strong> This assessment corresponds to an Educational Lab Reference environment and is segregated from production targets.</p>"
        if ctx["is_lab_reference"]
        else ""
    )

    findings_section = (
        f"<div class='section'><h2>Verified Technical Findings, Evidence &amp; Remediation</h2>{''.join(finding_blocks) or '<p>No technical findings recorded in this assessment.</p>'}</div>"
        if rtype in ("technical", "vulnerability")
        else ""
    )
    remediation_section = (
        f"<div class='section'><h2>Remediation Lifecycle, Ownership &amp; Retest Status</h2><table><tr><th>Finding ID</th><th>Title</th><th>Status</th><th>Owner</th><th>Due Date</th><th>Retest</th></tr>{retest_rows}</table></div>"
        if rtype in ("technical", "remediation", "executive")
        else ""
    )
    evidence_section = (
        f"<div class='section'><h2>Cryptographic Evidence Vault Inventory (SHA-256)</h2><table><tr><th>Evidence ID</th><th>Title</th><th>Filename</th><th>SHA-256 Digest</th><th>Redacted Preview</th></tr>{evidence_rows}</table></div>"
        if rtype in ("technical", "evidence")
        else ""
    )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SENTINELSEC — {esc(ctx['report_type_label'])} — {esc(a['name'])}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; max-width: 1020px; margin: 40px auto; padding: 0 24px; line-height: 1.6; }}
  h1, h2, h3 {{ color: #0f172a; }}
  .cover {{ border-bottom: 3px solid #0284c7; padding-bottom: 20px; margin-bottom: 28px; }}
  .brand {{ font-size: 13px; letter-spacing: 0.14em; font-weight: 700; color: #0369a1; text-transform: uppercase; }}
  .tagline {{ font-size: 12px; color: #475569; margin-top: 2px; }}
  .notice {{ background: #f8fafc; border-left: 3px solid #0284c7; padding: 10px 14px; font-size: 13px; }}
  .section {{ margin: 26px 0; }}
  table {{ width: 100%; border-collapse: collapse; margin: 12px 0; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; font-size: 13px; vertical-align: top; }}
  th {{ background: #f1f5f9; }}
  pre {{ background: #0f172a; color: #e2e8f0; padding: 10px; border-radius: 6px; overflow-x: auto; font-size: 12px; }}
  .finding {{ border: 1px solid #cbd5e1; border-radius: 6px; padding: 16px; margin-bottom: 16px; }}
  .meta {{ color: #475569; font-size: 13px; }}
  code {{ background: #f1f5f9; padding: 2px 5px; border-radius: 4px; font-size: 12px; }}
</style>
</head>
<body>
  <div class="cover">
    <div class="brand">SENTINELSEC SECURITY ASSESSMENT REPORT</div>
    <div class="tagline">{esc(ctx['tagline'])} &middot; Report Type: <strong>{esc(ctx['report_type_label'])}</strong></div>
    <h1>{esc(a['name'])}</h1>
    <p>Generated: {esc(ctx['generated_at'])} &middot; Reporting Period: {esc(ctx['reporting_period']['start'])} to {esc(ctx['reporting_period']['end'])} &middot; Basis: <strong>{esc(ctx['testing_nature'])}</strong></p>
    {lab_banner}
  </div>

  <div class="section">
    <h2>1. Assessment Identity &amp; Scope</h2>
    <table>
      <tr><th>Assessment ID</th><td>{esc(a['id'])}</td><th>Target</th><td>{esc(a['target_name'])} ({esc(a['target_url'])})</td></tr>
      <tr><th>Target Owner</th><td>{esc(a['target_owner'])}</td><th>Assessor</th><td>{esc(a['assessor'])}</td></tr>
      <tr><th>Authorization Status</th><td>{esc(a['authorization_status'])}</td><th>Authorized By</th><td>{esc(a['authorized_by'] or 'Pending')}</td></tr>
      <tr><th>Asset Criticality</th><td>{esc(a.get('asset_criticality') or 'Not Configured')}</td><th>Exposure Context</th><td>{esc(a.get('exposure_context') or 'Not Configured')}</td></tr>
      <tr><th>Testing Window</th><td>{esc(a['testing_window'])}</td><th>Expiration</th><td>{esc(a['expires_at'])}</td></tr>
    </table>
    <p>Permitted methods: {esc(a['permitted_methods'])}</p>
    <table><tr><th>Rule Type</th><th>Pattern</th><th>Active Scan Approved</th></tr>{scope_rows}</table>
  </div>

  <div class="section">
    <h2>2. Executive Summary &amp; Risk Posture</h2>
    <table>
      <tr><th>Total Findings</th><th>Open Findings</th><th>Fixed / Retested</th><th>Remediation Rate</th><th>Mean Open CVSS 4.0</th><th>Peak CVSS 4.0</th></tr>
      <tr><td>{m['total_findings']}</td><td>{m['open_findings']}</td><td>{m['fixed_findings']}</td><td>{esc(rem_rate_str)}</td><td>{esc(mean_cvss_str)}</td><td>{esc(max_cvss_str)}</td></tr>
    </table>
    <table>
      <tr><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Informational</th><th>Unknown</th></tr>
      <tr><td>{ctx['severity_counts']['Critical']}</td><td>{ctx['severity_counts']['High']}</td><td>{ctx['severity_counts']['Medium']}</td><td>{ctx['severity_counts']['Low']}</td><td>{ctx['severity_counts']['Informational']}</td><td>{ctx['severity_counts']['Unknown']}</td></tr>
    </table>
  </div>

  <div class="section">
    <h2>3. Data Sources &amp; Calculation Methodology</h2>
    <ul>{source_items}</ul>
    <p><strong>Calculation Methodology:</strong> {esc(ctx['calculation_methodology'])}</p>
    <p><strong>Assessment Methodology:</strong> {esc(a['methodology'])}</p>
  </div>

  <div class="section">
    <h2>4. Scanner Execution Provenance</h2>
    <table><tr><th>Scanner</th><th>Version</th><th>Mode</th><th>Execution Status</th><th>Hits</th></tr>{tools_rows}</table>
  </div>

  {compare_html}
  {findings_section}
  {remediation_section}
  {evidence_section}

  <div class="section">
    <h2>Unavailable, Unconfigured &amp; Unverified Disclosures</h2>
    <ul>{unavailable_items}</ul>
    <p><strong>Assessment Limitations:</strong> Findings and metrics reflect exclusively verified records stored in SQLite for the authorized scope. Automated scans do not establish the absence of unvalidated business-logic or authorization flaws.</p>
  </div>

  <div class="section">
    <h2>References &amp; Sign-Off Guidance</h2>
    <ul>
      <li>MITRE CWE &mdash; https://cwe.mitre.org/</li>
      <li>OWASP Top 10:2025 &mdash; https://owasp.org/Top10/</li>
      <li>OWASP API Security Top 10:2023 &mdash; https://owasp.org/API-Security/</li>
      <li>FIRST CVSS v4.0 Specification &mdash; https://www.first.org/cvss/v4.0/</li>
    </ul>
    <p>Testing status: <strong>{esc(ctx['testing_nature'])}</strong>. All Confirmed and Remediation Required findings should be resolved and verified through the SENTINELSEC retest workflow before production sign-off.</p>
  </div>
</body>
</html>
"""
    rep_id = f"RPT-{uuid.uuid4().hex[:8].upper()}"
    target = _confined_report_path(output_dir, assessment_id, rep_id, "html")
    target.write_text(html_doc, encoding="utf-8")
    digest = hashlib.sha256(html_doc.encode("utf-8")).hexdigest()

    _record_report(rep_id, assessment_id, "html", str(target), digest, generated_by, db_path, report_type=rtype)
    return {"id": rep_id, "format": "html", "report_type": rtype, "path": str(target), "sha256_hash": digest}


def _record_report(
    rep_id: str,
    assessment_id: str,
    fmt: str,
    file_path: str,
    sha256_hash: str,
    generated_by: str,
    db_path: str | None = None,
    report_type: str = "technical",
) -> None:
    now = datetime.now(timezone.utc).isoformat()
    conn = get_connection(db_path)
    try:
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(reports)").fetchall()}
        if "report_type" in cols:
            conn.execute(
                """
                INSERT INTO reports (id, assessment_id, report_type, format, file_path, sha256_hash, generated_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (rep_id, assessment_id, report_type, fmt, file_path, sha256_hash, generated_by, now),
            )
        else:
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
