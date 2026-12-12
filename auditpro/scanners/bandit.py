"""Bandit SAST adapter & JSON parser."""

from __future__ import annotations

import json
import subprocess  # nosec B404

from auditpro.core.finding import ingest_finding
from auditpro.scanners.base import (
    ScannerRunResult,
    detect_tool,
    record_scan_job,
    safe_json_loads,
    sanitize_artifact_segment,
    write_raw_artifact,
)


def parse_bandit_results(
    payload: dict,
    assessment_id: str,
    scan_job_id: str = "",
    db_path: str | None = None,
) -> list[str]:
    if not isinstance(payload, dict):
        raise ValueError("Bandit JSON payload must be an object")
    results = payload.get("results", [])
    if not isinstance(results, list):
        raise ValueError("Bandit JSON 'results' must be a list")

    finding_ids: list[str] = []
    for item in results:
        if not isinstance(item, dict):
            continue
        cwe_obj = item.get("issue_cwe") or {}
        if not isinstance(cwe_obj, dict):
            cwe_obj = {}
        cwe_id = cwe_obj.get("id")
        test_id = str(item.get("test_id", "BANDIT"))
        test_name = str(item.get("test_name", "security_issue"))
        filename = str(item.get("filename", "unknown"))
        line_no = item.get("line_number", 0)
        location = f"{filename}:{line_no}"
        code_snippet = str(item.get("code") or "").strip()
        confidence = str(item.get("issue_confidence", "MEDIUM")).title()
        more_info = str(item.get("more_info", "") or "")

        fid, _ = ingest_finding(
            assessment_id=assessment_id,
            scan_job_id=scan_job_id,
            title=f"[{test_id}] {item.get('issue_text', test_name)}",
            category=f"SAST ({test_name})",
            description=str(item.get("issue_text", "Bandit static analysis finding.")),
            cwe_id=cwe_id,
            affected_location=location,
            evidence_summary=code_snippet or f"Detected at {location}",
            impact="Static analysis flagged a potentially insecure construct requiring code review.",
            remediation=f"Review {location} and apply secure coding remediation. Reference: {more_info}",
            references=[more_info] if more_info else [],
            discovery_source="Bandit",
            confidence=confidence,
            validation_status="Needs Review",
            db_path=db_path,
        )
        finding_ids.append(fid)
    return finding_ids


def run_bandit_scan(
    target_path: str,
    assessment_id: str,
    evidence_dir: str | None = None,
    db_path: str | None = None,
) -> ScannerRunResult:
    tool = detect_tool("bandit")
    if not tool.installed:
        record_scan_job(
            assessment_id=assessment_id,
            scanner="Bandit",
            scanner_version="unavailable",
            scan_mode="sast",
            target=target_path,
            status="unavailable",
            error_message="bandit executable not found in PATH",
            db_path=db_path,
        )
        return ScannerRunResult(
            scanner="Bandit",
            version="unavailable",
            status="unavailable",
            error_message="bandit executable not found in PATH",
        )

    try:
        proc = subprocess.run(
            [tool.path, "-r", target_path, "-f", "json", "-q"],
            capture_output=True,
            text=True,
            timeout=60,
            shell=False,
        )
        payload = safe_json_loads(proc.stdout or "{}", dict)
        assert isinstance(payload, dict)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError) as exc:
        record_scan_job(
            assessment_id=assessment_id,
            scanner="Bandit",
            scanner_version=tool.version,
            scan_mode="sast",
            target=target_path,
            status="failed",
            error_message=str(exc),
            db_path=db_path,
        )
        return ScannerRunResult(
            scanner="Bandit",
            version=tool.version,
            status="failed",
            error_message=str(exc),
        )

    raw_path = ""
    if evidence_dir:
        raw_path = write_raw_artifact(
            evidence_dir,
            f"bandit_{sanitize_artifact_segment(assessment_id)}.json",
            json.dumps(payload, indent=2),
        )

    job_id = record_scan_job(
        assessment_id=assessment_id,
        scanner="Bandit",
        scanner_version=tool.version,
        scan_mode="sast",
        target=target_path,
        status="completed_with_findings" if payload.get("results") else "completed_clean",
        findings_count=len(payload.get("results", [])) if isinstance(payload.get("results"), list) else 0,
        raw_output_path=raw_path,
        db_path=db_path,
    )
    finding_ids = parse_bandit_results(payload, assessment_id, scan_job_id=job_id, db_path=db_path)
    return ScannerRunResult(
        scanner="Bandit",
        version=tool.version,
        status="completed_with_findings" if finding_ids else "completed_clean",
        findings_count=len(finding_ids),
        finding_ids=finding_ids,
        raw_output_path=raw_path,
    )
