"""Base scanner interfaces and safe subprocess helpers."""

from __future__ import annotations

import json
import re
import shutil
import subprocess  # nosec B404 - strictly argument-list execution without shell
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from auditpro.database import get_connection

MAX_SCANNER_OUTPUT_BYTES = 10 * 1024 * 1024  # 10 MiB safety cap


@dataclass
class ToolStatus:
    name: str
    installed: bool
    path: str
    version: str


@dataclass
class ScannerRunResult:
    scanner: str
    version: str
    status: str  # completed_with_findings | completed_clean | failed | unavailable
    findings_count: int = 0
    finding_ids: list[str] = field(default_factory=list)
    error_message: str = ""
    raw_output_path: str = ""
    summary: dict = field(default_factory=dict)


def sanitize_artifact_segment(raw: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9._-]", "_", (raw or "").strip()).strip("._")
    return clean or "default"


def safe_json_loads(raw_text: str, expected_type: type = dict) -> dict | list:
    if len(raw_text.encode("utf-8", errors="ignore")) > MAX_SCANNER_OUTPUT_BYTES:
        raise ValueError(f"Scanner output exceeds {MAX_SCANNER_OUTPUT_BYTES} bytes cap")
    parsed = json.loads(raw_text)
    if not isinstance(parsed, expected_type):
        raise ValueError(f"Unexpected scanner JSON root type: expected {expected_type.__name__}")
    return parsed


def write_raw_artifact(evidence_dir: str, filename: str, content: str) -> str:
    root = Path(evidence_dir).resolve()
    if root.is_symlink():
        raise ValueError("Evidence output directory cannot be a symlink")
    root.mkdir(parents=True, exist_ok=True)
    safe_name = sanitize_artifact_segment(filename)
    target = (root / safe_name).resolve()
    if not target.is_relative_to(root):
        raise ValueError("Path traversal detected in raw artifact filename")
    target.write_text(content, encoding="utf-8")
    return str(target)


def detect_tool(binary_name: str, version_args: list[str] | None = None) -> ToolStatus:
    exe = shutil.which(binary_name)
    if not exe:
        return ToolStatus(name=binary_name, installed=False, path="", version="not installed")

    args = version_args or ["--version"]
    try:
        proc = subprocess.run(
            [exe, *args],
            capture_output=True,
            text=True,
            timeout=5,
            shell=False,
        )
        ver_raw = (proc.stdout or proc.stderr or "").strip().splitlines()
        version = ver_raw[0][:80] if ver_raw else "installed"
    except (OSError, subprocess.SubprocessError):
        version = "installed"
    return ToolStatus(name=binary_name, installed=True, path=exe, version=version)


def record_scan_job(
    *,
    assessment_id: str,
    scanner: str,
    scanner_version: str,
    scan_mode: str,
    target: str,
    status: str,
    findings_count: int = 0,
    summary: dict | None = None,
    raw_output_path: str = "",
    error_message: str = "",
    db_path: str | None = None,
) -> str:
    job_id = f"SCN-{uuid.uuid4().hex[:8].upper()}"
    now = datetime.now(timezone.utc).isoformat()
    conn = get_connection(db_path)
    try:
        conn.execute(
            """
            INSERT INTO scan_jobs (
                id, assessment_id, scanner, scanner_version, scan_mode, target,
                status, findings_count, summary_json, raw_output_path, error_message,
                started_at, finished_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                job_id,
                assessment_id,
                scanner,
                scanner_version,
                scan_mode,
                target,
                status,
                findings_count,
                json.dumps(summary or {}),
                raw_output_path,
                error_message,
                now,
                now,
            ),
        )
        conn.commit()
        return job_id
    finally:
        conn.close()
