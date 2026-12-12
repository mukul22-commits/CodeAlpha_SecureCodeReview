"""Semgrep SAST adapter with JSON parser."""

from __future__ import annotations

import json
import subprocess  # nosec B404

from auditpro.core.finding import ingest_finding
from auditpro.scanners.base import ScannerRunResult, detect_tool, record_scan_job, safe_json_loads


def parse_semgrep_results(payload: dict, assessment_id: str, scan_job_id: str = "", db_path: str | None = None) -> list[str]:
    if not isinstance(payload, dict):
        raise ValueError("Semgrep JSON payload must be an object")
    results = payload.get("results", [])
    if not isinstance(results, list):
        raise ValueError("Semgrep JSON 'results' must be a list")

    finding_ids: list[str] = []
    for item in results:
        if not isinstance(item, dict):
            continue
        extra = item.get("extra") or {}
        if not isinstance(extra, dict):
            extra = {}
        meta = extra.get("metadata") or {}
        if not isinstance(meta, dict):
            meta = {}
        cwe_list = meta.get("cwe") or []
        cwe_id = str(cwe_list[0]).split(":")[0] if isinstance(cwe_list, list) and cwe_list else None
        path = str(item.get("path", "unknown"))
        line = (item.get("start") or {}).get("line", 0) if isinstance(item.get("start"), dict) else 0
        fid, _ = ingest_finding(
            assessment_id=assessment_id,
            scan_job_id=scan_job_id,
            title=f"[Semgrep] {item.get('check_id', 'rule')}",
            category="SAST (Semgrep)",
            description=str(extra.get("message", "Semgrep static analysis match.")),
            cwe_id=cwe_id,
            affected_location=f"{path}:{line}",
            evidence_summary=str(extra.get("lines", "") or f"Matched at {path}:{line}"),
            impact="Semgrep static rule detected a potentially unsafe pattern.",
            remediation=str(meta.get("fix", "Review code context and remediate per OWASP guidelines.")),
            discovery_source="Semgrep",
            confidence=str(meta.get("confidence", "MEDIUM")).title(),
            validation_status="Needs Review",
            db_path=db_path,
        )
        finding_ids.append(fid)
    return finding_ids


def run_semgrep_scan(target_path: str, assessment_id: str, db_path: str | None = None) -> ScannerRunResult:
    tool = detect_tool("semgrep")
    if not tool.installed:
        record_scan_job(
            assessment_id=assessment_id,
            scanner="Semgrep",
            scanner_version="unavailable",
            scan_mode="sast",
            target=target_path,
            status="unavailable",
            error_message="semgrep executable not found in PATH",
            db_path=db_path,
        )
        return ScannerRunResult("Semgrep", "unavailable", "unavailable", error_message="semgrep executable not found in PATH")

    try:
        proc = subprocess.run([tool.path, "--config", "auto", "--json", target_path], capture_output=True, text=True, timeout=120, shell=False)
        payload = safe_json_loads(proc.stdout or "{}", dict)
        assert isinstance(payload, dict)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError) as exc:
        record_scan_job(
            assessment_id=assessment_id,
            scanner="Semgrep",
            scanner_version=tool.version,
            scan_mode="sast",
            target=target_path,
            status="failed",
            error_message=str(exc),
            db_path=db_path,
        )
        return ScannerRunResult("Semgrep", tool.version, "failed", error_message=str(exc))

    job_id = record_scan_job(
        assessment_id=assessment_id,
        scanner="Semgrep",
        scanner_version=tool.version,
        scan_mode="sast",
        target=target_path,
        status="completed_with_findings" if payload.get("results") else "completed_clean",
        findings_count=len(payload.get("results", [])) if isinstance(payload.get("results"), list) else 0,
        db_path=db_path,
    )
    fids = parse_semgrep_results(payload, assessment_id, scan_job_id=job_id, db_path=db_path)
    return ScannerRunResult("Semgrep", tool.version, "completed_with_findings" if fids else "completed_clean", len(fids), fids)
