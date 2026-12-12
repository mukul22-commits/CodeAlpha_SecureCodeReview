"""Gitleaks secret detection adapter."""

from __future__ import annotations

import json
import subprocess  # nosec B404

from auditpro.core.finding import ingest_finding
from auditpro.scanners.base import ScannerRunResult, detect_tool, record_scan_job, safe_json_loads


def parse_gitleaks_results(items: list[dict], assessment_id: str, scan_job_id: str = "", db_path: str | None = None) -> list[str]:
    if not isinstance(items, list):
        raise ValueError("Gitleaks JSON payload must be a list")
    finding_ids: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        file_p = str(item.get("File", "unknown"))
        line = item.get("StartLine", 0)
        rule = str(item.get("RuleID", "secret"))
        fid, _ = ingest_finding(
            assessment_id=assessment_id,
            scan_job_id=scan_job_id,
            title=f"Hardcoded secret detected ({rule})",
            category="Secret Exposure",
            description=str(item.get("Description", f"Gitleaks matched rule {rule}.")),
            cwe_id="CWE-798",
            affected_location=f"{file_p}:{line}",
            evidence_summary="[REDACTED SECRET MATCH — line reference preserved]",
            impact="Committed secrets enable unauthorized access to services or repositories.",
            remediation="Revoke/rotate the credential immediately and move to environment-based secret injection.",
            discovery_source="Gitleaks",
            confidence="High",
            validation_status="Needs Review",
            db_path=db_path,
        )
        finding_ids.append(fid)
    return finding_ids


def run_gitleaks_scan(target_path: str, assessment_id: str, db_path: str | None = None) -> ScannerRunResult:
    tool = detect_tool("gitleaks", ["version"])
    if not tool.installed:
        record_scan_job(
            assessment_id=assessment_id,
            scanner="Gitleaks",
            scanner_version="unavailable",
            scan_mode="sast",
            target=target_path,
            status="unavailable",
            error_message="gitleaks executable not found in PATH",
            db_path=db_path,
        )
        return ScannerRunResult("Gitleaks", "unavailable", "unavailable", error_message="gitleaks executable not found in PATH")

    try:
        proc = subprocess.run([tool.path, "detect", "--no-git", "--source", target_path, "--report-format", "json", "--report-path", "-"], capture_output=True, text=True, timeout=60, shell=False)
        items = safe_json_loads(proc.stdout or "[]", list)
        assert isinstance(items, list)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError) as exc:
        record_scan_job(
            assessment_id=assessment_id,
            scanner="Gitleaks",
            scanner_version=tool.version,
            scan_mode="sast",
            target=target_path,
            status="failed",
            error_message=str(exc),
            db_path=db_path,
        )
        return ScannerRunResult("Gitleaks", tool.version, "failed", error_message=str(exc))

    job_id = record_scan_job(
        assessment_id=assessment_id,
        scanner="Gitleaks",
        scanner_version=tool.version,
        scan_mode="sast",
        target=target_path,
        status="completed_with_findings" if items else "completed_clean",
        findings_count=len(items),
        db_path=db_path,
    )
    fids = parse_gitleaks_results(items, assessment_id, scan_job_id=job_id, db_path=db_path)
    return ScannerRunResult("Gitleaks", tool.version, "completed_with_findings" if fids else "completed_clean", len(fids), fids)
