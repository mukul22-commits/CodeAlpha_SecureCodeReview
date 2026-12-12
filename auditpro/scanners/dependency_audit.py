"""Dependency inventory parser & pip-audit adapter (never invents CVEs)."""

from __future__ import annotations

import json
import subprocess  # nosec B404
import uuid
from datetime import datetime, timezone
from pathlib import Path

from auditpro.database import get_connection
from auditpro.scanners.base import ScannerRunResult, detect_tool, record_scan_job, safe_json_loads

MAX_MANIFEST_BYTES = 2 * 1024 * 1024  # 2 MiB cap for manifest files


def _save_dependency_row(
    *,
    assessment_id: str,
    ecosystem: str,
    package_name: str,
    installed_version: str,
    advisory_source: str,
    scanner_provenance: str,
    vuln_id: str = "",
    affected_range: str = "",
    fixed_version: str = "",
    severity: str = "Informational",
    db_path: str | None = None,
) -> None:
    now = datetime.now(timezone.utc).isoformat()
    conn = get_connection(db_path)
    try:
        conn.execute(
            """
            INSERT INTO dependencies (
                id, assessment_id, ecosystem, package_name, installed_version,
                affected_range, vuln_id, fixed_version, advisory_source, severity,
                scanner_provenance, detected_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                f"DEP-{uuid.uuid4().hex[:8].upper()}",
                assessment_id,
                ecosystem,
                package_name,
                installed_version,
                affected_range,
                vuln_id,
                fixed_version,
                advisory_source,
                severity,
                scanner_provenance,
                now,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def run_dependency_audit(target_path: str, assessment_id: str, db_path: str | None = None) -> ScannerRunResult:
    root = Path(target_path).resolve()
    manifest_count = 0
    pkg_count = 0

    pkg_json = root / "package.json"
    if pkg_json.is_file() and not pkg_json.is_symlink() and pkg_json.stat().st_size <= MAX_MANIFEST_BYTES:
        manifest_count += 1
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                for section in ("dependencies", "devDependencies"):
                    sec_obj = data.get(section) or {}
                    if not isinstance(sec_obj, dict):
                        continue
                    for name, ver in sec_obj.items():
                        _save_dependency_row(
                            assessment_id=assessment_id,
                            ecosystem="npm",
                            package_name=str(name),
                            installed_version=str(ver),
                            advisory_source="package.json manifest inventory",
                            scanner_provenance="AuditPro-Manifest-Parser",
                            db_path=db_path,
                        )
                        pkg_count += 1
        except (OSError, json.JSONDecodeError):
            pass

    req_txt = root / "requirements.txt"
    if req_txt.is_file() and not req_txt.is_symlink() and req_txt.stat().st_size <= MAX_MANIFEST_BYTES:
        manifest_count += 1
        for line in req_txt.read_text(encoding="utf-8").splitlines():
            clean = line.strip()
            if not clean or clean.startswith("#"):
                continue
            pkg_name = clean.split("==")[0].split(">=")[0].split("<=")[0].strip()
            _save_dependency_row(
                assessment_id=assessment_id,
                ecosystem="pypi",
                package_name=pkg_name,
                installed_version=clean,
                advisory_source="requirements.txt manifest inventory",
                scanner_provenance="AuditPro-Manifest-Parser",
                db_path=db_path,
            )
            pkg_count += 1

    pip_audit = detect_tool("pip-audit")
    pip_audit_note = ""
    if not pip_audit.installed:
        pip_audit_note = "pip-audit not installed; manifest inventory collected without online CVE lookup."
        record_scan_job(
            assessment_id=assessment_id,
            scanner="pip-audit",
            scanner_version="unavailable",
            scan_mode="dependency",
            target=str(root),
            status="unavailable",
            error_message=pip_audit_note,
            db_path=db_path,
        )
    else:
        try:
            proc = subprocess.run([pip_audit.path, "-f", "json"], capture_output=True, text=True, timeout=60, shell=False)
            audit_data = safe_json_loads(proc.stdout or "[]", list)
            assert isinstance(audit_data, list)
            vuln_hits = 0
            for dep in audit_data:
                if not isinstance(dep, dict):
                    continue
                for vuln in dep.get("vulns", []) or []:
                    if not isinstance(vuln, dict):
                        continue
                    vuln_hits += 1
                    _save_dependency_row(
                        assessment_id=assessment_id,
                        ecosystem="pypi",
                        package_name=str(dep.get("name", "unknown")),
                        installed_version=str(dep.get("version", "unknown")),
                        vuln_id=str(vuln.get("id", "")),
                        fixed_version=",".join(str(v) for v in (vuln.get("fix_versions") or [])),
                        advisory_source="PyPA Advisory Database (pip-audit)",
                        severity="High",
                        scanner_provenance=f"pip-audit ({pip_audit.version})",
                        db_path=db_path,
                    )
            record_scan_job(
                assessment_id=assessment_id,
                scanner="pip-audit",
                scanner_version=pip_audit.version,
                scan_mode="dependency",
                target=str(root),
                status="completed_with_findings" if vuln_hits else "completed_clean",
                findings_count=vuln_hits,
                db_path=db_path,
            )
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError) as exc:
            pip_audit_note = str(exc)

    record_scan_job(
        assessment_id=assessment_id,
        scanner="AuditPro-Manifest-Parser",
        scanner_version="1.1.0",
        scan_mode="dependency",
        target=str(root),
        status="completed_clean",
        findings_count=0,
        summary={"manifests_parsed": manifest_count, "packages_inventoried": pkg_count, "note": pip_audit_note},
        db_path=db_path,
    )

    return ScannerRunResult(
        scanner="AuditPro-Manifest-Parser",
        version="1.1.0",
        status="completed_clean",
        findings_count=0,
        summary={"manifests_parsed": manifest_count, "packages_inventoried": pkg_count, "note": pip_audit_note},
    )
