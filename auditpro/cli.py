"""SENTINELSEC unified CLI (python3 secureaudit.py ...)."""

from __future__ import annotations

import argparse
import json
import platform
import sys
from pathlib import Path

from auditpro.core.assessment import create_assessment
from auditpro.core.cvss import evaluate_cvss4
from auditpro.core.finding import ingest_finding, list_findings
from auditpro.core.scope import validate_target_in_scope
from auditpro.database import DEFAULT_DB_PATH, get_connection
from auditpro.reports.html_report import generate_html_report, generate_json_report
from auditpro.reports.pdf_report import generate_pdf_report
from auditpro.scanners.bandit import parse_bandit_results, run_bandit_scan
from auditpro.scanners.base import detect_tool, record_scan_job, safe_json_loads
from auditpro.scanners.builtin_sast import run_builtin_sast
from auditpro.scanners.dependency_audit import run_dependency_audit
from auditpro.scanners.gitleaks import run_gitleaks_scan
from auditpro.scanners.semgrep import run_semgrep_scan
from auditpro.scanners.trivy import run_trivy_scan
from auditpro.scanners.zap import passive_http_scan, run_zap_scan


def _assessment_exists(assessment_id: str, db_path: str | None) -> bool:
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT 1 FROM assessments WHERE id = ?", (assessment_id,)).fetchone()
        return row is not None
    finally:
        conn.close()


def _ensure_cli_assessment(assessment_id: str | None, target_label: str, db_path: str | None) -> str:
    if assessment_id:
        if not _assessment_exists(assessment_id, db_path):
            raise ValueError(f"Assessment '{assessment_id}' not found")
        return assessment_id
    return create_assessment(
        name=f"CLI Assessment ({target_label})",
        target_name=target_label,
        target_url=target_label if target_label.startswith("http") else "http://127.0.0.1:3000",
        target_owner="Local Operator",
        assessor="CLI Operator",
        authorization_status="Authorized",
        authorized_by="CLI Operator",
        scope_rules=[{"rule_type": "url", "pattern": "http://127.0.0.1", "allow_active": False}],
        db_path=db_path,
    )


def cmd_doctor(args: argparse.Namespace) -> int:
    tools = [
        detect_tool("python3"),
        detect_tool("node"),
        detect_tool("npm"),
        detect_tool("bandit"),
        detect_tool("semgrep"),
        detect_tool("pip-audit"),
        detect_tool("gitleaks", ["version"]),
        detect_tool("trivy"),
        detect_tool("checkov"),
        detect_tool("zaproxy"),
    ]
    conn = get_connection(args.db)
    conn.close()
    report = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "database": args.db or DEFAULT_DB_PATH,
        "tools": [t.__dict__ for t in tools],
    }
    print(json.dumps(report, indent=2))
    return 0


def cmd_validate_scope(args: argparse.Namespace) -> int:
    decision = validate_target_in_scope(
        args.target,
        args.assessment_id,
        scan_mode=args.mode,
        db_path=args.db,
    )
    print(json.dumps(decision.__dict__, indent=2))
    return 0 if decision.allowed else 2


def cmd_sast(args: argparse.Namespace) -> int:
    try:
        aid = _ensure_cli_assessment(args.assessment_id, args.path, args.db)
    except ValueError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2
    results = [
        run_builtin_sast(args.path, aid, evidence_dir="evidence", db_path=args.db).__dict__,
        run_bandit_scan(args.path, aid, evidence_dir="evidence", db_path=args.db).__dict__,
        run_semgrep_scan(args.path, aid, db_path=args.db).__dict__,
        run_gitleaks_scan(args.path, aid, db_path=args.db).__dict__,
    ]
    print(json.dumps({"assessment_id": aid, "results": results}, indent=2))
    return 0


def cmd_dependencies(args: argparse.Namespace) -> int:
    try:
        aid = _ensure_cli_assessment(args.assessment_id, args.path, args.db)
    except ValueError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2
    dep_res = run_dependency_audit(args.path, aid, db_path=args.db).__dict__
    trivy_res = run_trivy_scan(args.path, aid, db_path=args.db).__dict__
    print(json.dumps({"assessment_id": aid, "results": [dep_res, trivy_res]}, indent=2))
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    decision = validate_target_in_scope(args.target, args.assessment_id, scan_mode=args.mode, db_path=args.db)
    if not decision.allowed:
        print(json.dumps({"error": "Scope validation failed", "reason": decision.reason}, indent=2), file=sys.stderr)
        return 2
    passive_res = passive_http_scan(args.target, args.assessment_id, db_path=args.db).__dict__
    zap_res = run_zap_scan(args.target, args.assessment_id, mode=args.mode, db_path=args.db).__dict__
    print(json.dumps({"assessment_id": args.assessment_id, "passive": passive_res, "zap": zap_res}, indent=2))
    return 0


def cmd_findings_list(args: argparse.Namespace) -> int:
    items = list_findings(args.assessment_id, db_path=args.db)
    print(json.dumps({"count": len(items), "findings": items}, indent=2))
    return 0


def cmd_findings_create(args: argparse.Namespace) -> int:
    if not _assessment_exists(args.assessment_id, args.db):
        print(json.dumps({"error": f"Assessment '{args.assessment_id}' not found"}), file=sys.stderr)
        return 2
    try:
        cvss_res = evaluate_cvss4(args.cvss_vector, args.scoring_rationale or "")
        fid, created = ingest_finding(
            assessment_id=args.assessment_id,
            title=args.title,
            category=args.category,
            description=args.description,
            cwe_id=args.cwe_id,
            affected_location=args.affected_location,
            affected_parameter=args.affected_parameter or "",
            evidence_summary=args.evidence_summary,
            impact=args.impact,
            remediation=args.remediation,
            reproduction_steps=args.reproduction_steps or "",
            cvss_vector=cvss_res.vector,
            scoring_rationale=cvss_res.rationale,
            discovery_source=args.discovery_source or "Manual",
            confidence=args.confidence or "High",
            validation_status=args.validation_status or "Needs Review",
            db_path=args.db,
        )
    except ValueError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    print(
        json.dumps(
            {
                "id": fid,
                "created": created,
                "cvss_score": cvss_res.score,
                "severity": cvss_res.severity,
                "cvss_vector": cvss_res.vector,
                "macrovector": cvss_res.macrovector,
                "nomenclature": cvss_res.nomenclature,
            },
            indent=2,
        )
    )
    return 0


def cmd_findings_import_bandit(args: argparse.Namespace) -> int:
    if not _assessment_exists(args.assessment_id, args.db):
        print(json.dumps({"error": f"Assessment '{args.assessment_id}' not found"}), file=sys.stderr)
        return 2
    file_path = Path(args.file).resolve()
    if not file_path.is_file() or file_path.is_symlink():
        print(json.dumps({"error": "Bandit artifact JSON file not found"}), file=sys.stderr)
        return 2
    try:
        payload = safe_json_loads(file_path.read_text(encoding="utf-8"), dict)
        assert isinstance(payload, dict)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(json.dumps({"error": f"Invalid Bandit JSON: {exc}"}), file=sys.stderr)
        return 2

    results = payload.get("results", [])
    job_id = record_scan_job(
        assessment_id=args.assessment_id,
        scanner="Bandit-Artifact-Import",
        scanner_version="1.9.4 (historical artifact)",
        scan_mode="sast",
        target=str(file_path.name),
        status="completed_with_findings" if results else "completed_clean",
        findings_count=len(results) if isinstance(results, list) else 0,
        raw_output_path=args.file,
        db_path=args.db,
    )
    fids = parse_bandit_results(payload, args.assessment_id, scan_job_id=job_id, db_path=args.db)
    print(json.dumps({"imported": len(fids), "job_id": job_id}, indent=2))
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    out_dir = args.output_dir or "reports/generated"
    try:
        if args.format == "html":
            res = generate_html_report(
                args.assessment_id,
                out_dir,
                db_path=args.db,
                report_type=args.report_type,
                compare_assessment_id=args.compare_assessment_id,
            )
        elif args.format == "pdf":
            res = generate_pdf_report(
                args.assessment_id,
                out_dir,
                db_path=args.db,
                report_type=args.report_type,
                compare_assessment_id=args.compare_assessment_id,
            )
        else:
            res = generate_json_report(
                args.assessment_id,
                out_dir,
                db_path=args.db,
                report_type=args.report_type,
                compare_assessment_id=args.compare_assessment_id,
            )
    except ValueError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2
    print(json.dumps(res, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="secureaudit.py", description="SENTINELSEC Security Assessment CLI")
    parser.add_argument("--db", default=None, help="Override SQLite database path")
    sub = parser.add_subparsers(dest="command", required=True)

    p_doc = sub.add_parser("doctor", help="Check installed tools, versions, and database status")
    p_doc.set_defaults(func=cmd_doctor)

    p_val = sub.add_parser("validate-scope", help="Validate target URL against assessment scope & SSRF rules")
    p_val.add_argument("--target", required=True)
    p_val.add_argument("--assessment-id", required=True)
    p_val.add_argument("--mode", choices=["passive", "active"], default="passive")
    p_val.set_defaults(func=cmd_validate_scope)

    p_sast = sub.add_parser("sast", help="Run SAST analyzers against a local directory")
    p_sast.add_argument("--path", required=True)
    p_sast.add_argument("--assessment-id", default=None)
    p_sast.set_defaults(func=cmd_sast)

    p_dep = sub.add_parser("dependencies", help="Inventory dependencies and run available audit tools")
    p_dep.add_argument("--path", required=True)
    p_dep.add_argument("--assessment-id", default=None)
    p_dep.set_defaults(func=cmd_dependencies)

    p_scan = sub.add_parser("scan", help="Run authorized passive/DAST scan against a scoped target URL")
    p_scan.add_argument("--target", required=True)
    p_scan.add_argument("--assessment-id", required=True)
    p_scan.add_argument("--mode", choices=["passive", "active"], default="passive")
    p_scan.set_defaults(func=cmd_scan)

    p_find = sub.add_parser("findings", help="Manage and inspect findings")
    find_sub = p_find.add_subparsers(dest="findings_cmd", required=True)

    p_flist = find_sub.add_parser("list", help="List normalized findings")
    p_flist.add_argument("--assessment-id", default=None)
    p_flist.set_defaults(func=cmd_findings_list)

    p_fcreate = find_sub.add_parser("create", help="Create a finding scored with CVSS 4.0")
    p_fcreate.add_argument("--assessment-id", required=True)
    p_fcreate.add_argument("--title", required=True)
    p_fcreate.add_argument("--category", required=True)
    p_fcreate.add_argument("--cwe-id", required=True)
    p_fcreate.add_argument("--affected-location", required=True)
    p_fcreate.add_argument("--affected-parameter", default="")
    p_fcreate.add_argument("--description", required=True)
    p_fcreate.add_argument("--evidence-summary", required=True)
    p_fcreate.add_argument("--impact", required=True)
    p_fcreate.add_argument("--remediation", required=True)
    p_fcreate.add_argument("--reproduction-steps", default="")
    p_fcreate.add_argument("--cvss-vector", required=True)
    p_fcreate.add_argument("--scoring-rationale", default="")
    p_fcreate.add_argument("--discovery-source", default="Manual")
    p_fcreate.add_argument("--confidence", default="High")
    p_fcreate.add_argument("--validation-status", default="Needs Review")
    p_fcreate.set_defaults(func=cmd_findings_create)

    p_fbandit = find_sub.add_parser("import-bandit", help="Import historical Bandit JSON baseline safely")
    p_fbandit.add_argument("--assessment-id", required=True)
    p_fbandit.add_argument("--file", required=True)
    p_fbandit.set_defaults(func=cmd_findings_import_bandit)

    p_rep = sub.add_parser("report", help="Generate HTML, PDF, or JSON assessment report")
    p_rep.add_argument("--assessment-id", required=True)
    p_rep.add_argument("--format", choices=["html", "pdf", "json"], default="html")
    p_rep.add_argument(
        "--report-type",
        choices=["executive", "technical", "vulnerability", "remediation", "evidence", "comparison"],
        default="technical",
    )
    p_rep.add_argument("--compare-assessment-id", default=None)
    p_rep.add_argument("--output-dir", default="reports/generated")
    p_rep.set_defaults(func=cmd_report)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)
