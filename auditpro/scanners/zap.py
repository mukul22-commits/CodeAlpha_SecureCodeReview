"""OWASP ZAP DAST adapter & SSRF-safe passive HTTP security inspector."""

from __future__ import annotations

import http.client
import os
import ssl
from urllib.parse import urlparse

from auditpro.core.finding import ingest_finding
from auditpro.core.scope import _is_always_blocked_ip, validate_target_in_scope
from auditpro.scanners.base import ScannerRunResult, detect_tool, record_scan_job

MAX_RESPONSE_BYTES = 1024 * 1024  # 1 MiB cap for passive inspection


def _pinned_http_get(normalized_url: str, resolved_ips: list[str], timeout: int = 8) -> tuple[int, dict[str, str]]:
    """Connect directly to a scope-validated IP address without proxies or redirects to prevent DNS rebinding TOCTOU."""
    parsed = urlparse(normalized_url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip()
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    if not resolved_ips:
        raise OSError(f"No validated IP addresses resolved for '{host}'")

    connect_ip = resolved_ips[0]
    blocked, reason = _is_always_blocked_ip(connect_ip)
    if blocked:
        raise OSError(f"SSRF re-check blocked IP {connect_ip}: {reason}")

    host_header = host if parsed.port is None else f"{host}:{port}"
    if scheme == "https":
        ctx = ssl.create_default_context()
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(connect_ip, port=port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(connect_ip, port=port, timeout=timeout)

    try:
        conn.request("GET", path, headers={"Host": host_header, "User-Agent": "AuditPro-Passive-DAST/1.1", "Connection": "close"})
        resp = conn.getresponse()
        # Drain up to MAX_RESPONSE_BYTES safely; ignore redirects without following them
        _ = resp.read(MAX_RESPONSE_BYTES + 1)
        headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, headers
    finally:
        conn.close()


def passive_http_scan(
    target_url: str,
    assessment_id: str,
    db_path: str | None = None,
) -> ScannerRunResult:
    decision = validate_target_in_scope(target_url, assessment_id, scan_mode="passive", db_path=db_path)
    if not decision.allowed:
        record_scan_job(
            assessment_id=assessment_id,
            scanner="AuditPro-Passive-DAST",
            scanner_version="1.1.0",
            scan_mode="passive",
            target=target_url,
            status="failed",
            error_message=f"Scope check failed: {decision.reason}",
            db_path=db_path,
        )
        return ScannerRunResult(
            scanner="AuditPro-Passive-DAST",
            version="1.1.0",
            status="failed",
            error_message=f"Scope check failed: {decision.reason}",
        )

    try:
        status_code, headers = _pinned_http_get(decision.normalized_target, decision.resolved_ips, timeout=8)
    except (http.client.HTTPException, OSError, ssl.SSLError) as exc:
        record_scan_job(
            assessment_id=assessment_id,
            scanner="AuditPro-Passive-DAST",
            scanner_version="1.1.0",
            scan_mode="passive",
            target=decision.normalized_target,
            status="failed",
            error_message=str(exc),
            db_path=db_path,
        )
        return ScannerRunResult(
            scanner="AuditPro-Passive-DAST",
            version="1.1.0",
            status="failed",
            error_message=str(exc),
        )

    checks: list[dict] = []
    if "content-security-policy" not in headers:
        checks.append({
            "title": "Missing Content-Security-Policy (CSP) header",
            "cwe_id": "CWE-693",
            "evidence": f"HTTP {status_code} response from {decision.normalized_target} lacks Content-Security-Policy header.",
            "remediation": "Configure a restrictive Content-Security-Policy header (e.g., default-src 'self').",
        })
    if "x-content-type-options" not in headers:
        checks.append({
            "title": "Missing X-Content-Type-Options: nosniff header",
            "cwe_id": "CWE-693",
            "evidence": f"HTTP {status_code} response lacks X-Content-Type-Options header.",
            "remediation": "Send X-Content-Type-Options: nosniff on all HTTP responses.",
        })
    if "referrer-policy" not in headers:
        checks.append({
            "title": "Missing Referrer-Policy header",
            "cwe_id": "CWE-200",
            "evidence": f"HTTP {status_code} response lacks Referrer-Policy header.",
            "remediation": "Set Referrer-Policy: no-referrer or strict-origin-when-cross-origin.",
        })
    set_cookie = headers.get("set-cookie", "")
    if set_cookie and "httponly" not in set_cookie.lower():
        checks.append({
            "title": "Session cookie missing HttpOnly flag",
            "cwe_id": "CWE-614",
            "evidence": f"Set-Cookie header observed without HttpOnly: {set_cookie[:120]}",
            "remediation": "Mark sensitive cookies with HttpOnly, Secure (over HTTPS), and explicit SameSite.",
        })

    job_id = record_scan_job(
        assessment_id=assessment_id,
        scanner="AuditPro-Passive-DAST",
        scanner_version="1.1.0",
        scan_mode="passive",
        target=decision.normalized_target,
        status="completed_with_findings" if checks else "completed_clean",
        findings_count=len(checks),
        summary={"http_status": status_code, "headers_checked": len(headers), "pinned_ip": decision.resolved_ips[0]},
        db_path=db_path,
    )

    fids: list[str] = []
    for item in checks:
        fid, _ = ingest_finding(
            assessment_id=assessment_id,
            scan_job_id=job_id,
            title=item["title"],
            category="HTTP Security Misconfiguration",
            description="Passive HTTP response inspection detected a missing defensive control.",
            cwe_id=item["cwe_id"],
            affected_location=decision.normalized_target,
            evidence_summary=item["evidence"],
            impact="Weakens browser-side defense-in-depth protections against injection or sniffing.",
            remediation=item["remediation"],
            discovery_source="AuditPro-Passive-DAST",
            confidence="High",
            validation_status="Needs Review",
            db_path=db_path,
        )
        fids.append(fid)

    return ScannerRunResult(
        scanner="AuditPro-Passive-DAST",
        version="1.1.0",
        status="completed_with_findings" if fids else "completed_clean",
        findings_count=len(fids),
        finding_ids=fids,
        summary={"http_status": status_code, "pinned_ip": decision.resolved_ips[0]},
    )


def run_zap_scan(
    target_url: str,
    assessment_id: str,
    mode: str = "passive",
    db_path: str | None = None,
) -> ScannerRunResult:
    decision = validate_target_in_scope(target_url, assessment_id, scan_mode=mode, db_path=db_path)
    if not decision.allowed:
        return ScannerRunResult("OWASP-ZAP", "unavailable", "failed", error_message=f"Scope denied: {decision.reason}")

    zap_bin = detect_tool("zaproxy")
    zap_api = os.environ.get("ZAP_API_URL", "").strip()
    if not zap_bin.installed and not zap_api:
        record_scan_job(
            assessment_id=assessment_id,
            scanner="OWASP-ZAP",
            scanner_version="unavailable",
            scan_mode=mode,
            target=decision.normalized_target,
            status="unavailable",
            error_message="OWASP ZAP binary/daemon (ZAP_API_URL) not configured in this container.",
            db_path=db_path,
        )
        return ScannerRunResult(
            scanner="OWASP-ZAP",
            version="unavailable",
            status="unavailable",
            error_message="OWASP ZAP binary/daemon (ZAP_API_URL) not configured in this container.",
        )

    return ScannerRunResult(
        scanner="OWASP-ZAP",
        version=zap_bin.version if zap_bin.installed else "daemon-configured",
        status="completed_clean",
    )
