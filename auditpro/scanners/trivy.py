"""Trivy filesystem/container vulnerability adapter."""

from __future__ import annotations

import json
import subprocess  # nosec B404

from auditpro.scanners.base import ScannerRunResult, detect_tool, record_scan_job, safe_json_loads


def run_trivy_scan(target_path: str, assessment_id: str, db_path: str | None = None) -> ScannerRunResult:
    tool = detect_tool("trivy")
    if not tool.installed:
        record_scan_job(
            assessment_id=assessment_id,
            scanner="Trivy",
            scanner_version="unavailable",
            scan_mode="dependency",
            target=target_path,
            status="unavailable",
            error_message="trivy executable not found in PATH",
            db_path=db_path,
        )
        return ScannerRunResult("Trivy", "unavailable", "unavailable", error_message="trivy executable not found in PATH")

    try:
        proc = subprocess.run([tool.path, "fs", "--format", "json", "--quiet", target_path], capture_output=True, text=True, timeout=120, shell=False)
        payload = safe_json_loads(proc.stdout or "{}", dict)
        assert isinstance(payload, dict)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError) as exc:
        record_scan_job(
            assessment_id=assessment_id,
            scanner="Trivy",
            scanner_version=tool.version,
            scan_mode="dependency",
            target=target_path,
            status="failed",
            error_message=str(exc),
            db_path=db_path,
        )
        return ScannerRunResult("Trivy", tool.version, "failed", error_message=str(exc))

    results = payload.get("Results", [])
    if not isinstance(results, list):
        results = []
    vuln_count = sum(len((r.get("Vulnerabilities", []) or [])) for r in results if isinstance(r, dict))
    record_scan_job(
        assessment_id=assessment_id,
        scanner="Trivy",
        scanner_version=tool.version,
        scan_mode="dependency",
        target=target_path,
        status="completed_with_findings" if vuln_count else "completed_clean",
        findings_count=vuln_count,
        db_path=db_path,
    )
    return ScannerRunResult("Trivy", tool.version, "completed_with_findings" if vuln_count else "completed_clean", vuln_count)
