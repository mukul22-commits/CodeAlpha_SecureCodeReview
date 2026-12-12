"""SQLite persistence layer shared between AuditPro Python CLI and Node.js backend."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

DEFAULT_DB_PATH = os.environ.get(
    "AUDITPRO_DB_PATH",
    str(Path(__file__).resolve().parent.parent / "data" / "auditpro.db"),
)

VALID_FINDING_STATUSES = (
    "New",
    "Triaged",
    "Needs Review",
    "Confirmed",
    "Assigned",
    "In Progress",
    "Remediation Required",
    "Fixed",
    "Retest Requested",
    "Retested",
    "False Positive",
    "Accepted Risk",
)

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('Admin', 'Tester', 'Viewer')),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assessments (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    target_name TEXT NOT NULL,
    target_url TEXT NOT NULL,
    target_owner TEXT NOT NULL,
    authorization_status TEXT NOT NULL DEFAULT 'Draft'
        CHECK(authorization_status IN (
            'Draft', 'Awaiting Authorization', 'Authorized',
            'In Progress', 'Validation Pending', 'Completed', 'Archived'
        )),
    status TEXT NOT NULL DEFAULT 'Draft',
    methodology TEXT NOT NULL,
    assessor TEXT NOT NULL,
    authorized_by TEXT DEFAULT '',
    authorized_at TEXT DEFAULT '',
    expires_at TEXT NOT NULL,
    testing_window TEXT NOT NULL,
    permitted_methods TEXT NOT NULL,
    asset_criticality TEXT NOT NULL DEFAULT '',
    exposure_context TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scope_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT NOT NULL,
    rule_type TEXT NOT NULL CHECK(rule_type IN ('domain', 'url', 'ip_cidr', 'exclude')),
    pattern TEXT NOT NULL,
    allow_active INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scan_jobs (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    scanner TEXT NOT NULL,
    scanner_version TEXT NOT NULL DEFAULT 'unknown',
    scan_mode TEXT NOT NULL DEFAULT 'passive' CHECK(scan_mode IN ('passive', 'active', 'sast', 'dependency', 'api')),
    target TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'completed_with_findings', 'completed_clean', 'failed', 'unavailable')),
    findings_count INTEGER NOT NULL DEFAULT 0,
    summary_json TEXT NOT NULL DEFAULT '{}',
    raw_output_path TEXT DEFAULT '',
    error_message TEXT DEFAULT '',
    started_at TEXT NOT NULL,
    finished_at TEXT DEFAULT '',
    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    scan_job_id TEXT DEFAULT '',
    fingerprint TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('Critical', 'High', 'Medium', 'Low', 'Informational')),
    cvss_version TEXT NOT NULL DEFAULT '4.0',
    cvss_score REAL NOT NULL,
    cvss_vector TEXT NOT NULL,
    scoring_rationale TEXT NOT NULL,
    cwe_id TEXT NOT NULL,
    cwe_name TEXT NOT NULL,
    owasp_id TEXT NOT NULL,
    owasp_name TEXT NOT NULL,
    owasp_version TEXT NOT NULL DEFAULT '2025',
    affected_location TEXT NOT NULL,
    affected_parameter TEXT DEFAULT '',
    evidence_summary TEXT NOT NULL,
    impact TEXT NOT NULL,
    remediation TEXT NOT NULL,
    reproduction_steps TEXT DEFAULT '',
    references_json TEXT NOT NULL DEFAULT '[]',
    discovery_source TEXT NOT NULL,
    confidence TEXT NOT NULL CHECK(confidence IN ('High', 'Medium', 'Low')),
    validation_status TEXT NOT NULL DEFAULT 'New'
        CHECK(validation_status IN (
            'New', 'Triaged', 'Needs Review', 'Confirmed', 'Assigned', 'In Progress',
            'Remediation Required', 'Fixed', 'Retest Requested', 'Retested',
            'False Positive', 'Accepted Risk'
        )),
    retest_status TEXT NOT NULL DEFAULT 'Not Retested',
    assigned_to TEXT NOT NULL DEFAULT '',
    due_date TEXT NOT NULL DEFAULT '',
    remediation_notes TEXT NOT NULL DEFAULT '',
    retest_requested_by TEXT NOT NULL DEFAULT '',
    retest_requested_at TEXT NOT NULL DEFAULT '',
    retest_result TEXT NOT NULL DEFAULT '',
    verified_by TEXT NOT NULL DEFAULT '',
    verified_at TEXT NOT NULL DEFAULT '',
    risk_acceptance_reason TEXT NOT NULL DEFAULT '',
    risk_accepted_by TEXT NOT NULL DEFAULT '',
    risk_accepted_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_findings_assessment ON findings(assessment_id);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(assessment_id, fingerprint);

CREATE TABLE IF NOT EXISTS finding_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL,
    changed_by TEXT NOT NULL,
    field_name TEXT NOT NULL,
    old_value TEXT NOT NULL,
    new_value TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    changed_at TEXT NOT NULL,
    FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS evidence_items (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    finding_id TEXT DEFAULT '',
    title TEXT NOT NULL,
    evidence_type TEXT NOT NULL,
    filename TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    mime_type TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    redacted_preview TEXT NOT NULL DEFAULT '',
    uploaded_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS api_endpoints (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    auth_required INTEGER NOT NULL DEFAULT 0,
    security_scheme TEXT NOT NULL DEFAULT 'None',
    owasp_api_category TEXT NOT NULL DEFAULT 'API1:2023 Broken Object Level Authorization',
    test_status TEXT NOT NULL DEFAULT 'Needs Review'
        CHECK(test_status IN ('Needs Review', 'Tested Safe', 'Vulnerable', 'Not Applicable')),
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS dependencies (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    package_name TEXT NOT NULL,
    installed_version TEXT NOT NULL,
    affected_range TEXT DEFAULT '',
    vuln_id TEXT DEFAULT '',
    fixed_version TEXT DEFAULT '',
    advisory_source TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'Informational',
    scanner_provenance TEXT NOT NULL,
    detected_at TEXT NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    format TEXT NOT NULL CHECK(format IN ('html', 'pdf', 'json')),
    file_path TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    generated_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    ip_address TEXT NOT NULL DEFAULT '127.0.0.1',
    created_at TEXT NOT NULL
);
"""


def _migrate_schema(conn: sqlite3.Connection) -> None:
    """Safely upgrade existing v1.0/v1.1 SQLite tables to v1.2 without losing rows."""
    asm_cols = {r["name"] for r in conn.execute("PRAGMA table_info(assessments)").fetchall()}
    if "asset_criticality" not in asm_cols:
        conn.execute("ALTER TABLE assessments ADD COLUMN asset_criticality TEXT NOT NULL DEFAULT ''")
    if "exposure_context" not in asm_cols:
        conn.execute("ALTER TABLE assessments ADD COLUMN exposure_context TEXT NOT NULL DEFAULT ''")

    tbl_row = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='findings'").fetchone()
    tbl_sql = tbl_row["sql"] if tbl_row else ""
    if tbl_sql and "'Triaged'" not in tbl_sql:
        # Rebuild findings table cleanly to expand CHECK(validation_status IN (...)) and add lifecycle columns
        existing_cols = {r["name"] for r in conn.execute("PRAGMA table_info(findings)").fetchall()}
        new_cols_defaults = {
            "assigned_to": "''",
            "due_date": "''",
            "remediation_notes": "''",
            "retest_requested_by": "''",
            "retest_requested_at": "''",
            "retest_result": "''",
            "verified_by": "''",
            "verified_at": "''",
            "risk_acceptance_reason": "''",
            "risk_accepted_by": "''",
            "risk_accepted_at": "''",
        }
        base_cols = [
            "id", "assessment_id", "scan_job_id", "fingerprint", "title", "category", "description",
            "severity", "cvss_version", "cvss_score", "cvss_vector", "scoring_rationale",
            "cwe_id", "cwe_name", "owasp_id", "owasp_name", "owasp_version",
            "affected_location", "affected_parameter", "evidence_summary", "impact", "remediation",
            "reproduction_steps", "references_json", "discovery_source", "confidence",
            "validation_status", "retest_status",
            *new_cols_defaults.keys(),
            "created_at", "updated_at",
        ]
        select_exprs = [
            col if col in existing_cols else f"{new_cols_defaults[col]} AS {col}"
            for col in base_cols
        ]

        conn.execute("PRAGMA foreign_keys = OFF")
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                CREATE TABLE findings_v12_tmp (
                    id TEXT PRIMARY KEY,
                    assessment_id TEXT NOT NULL,
                    scan_job_id TEXT DEFAULT '',
                    fingerprint TEXT NOT NULL,
                    title TEXT NOT NULL,
                    category TEXT NOT NULL,
                    description TEXT NOT NULL,
                    severity TEXT NOT NULL CHECK(severity IN ('Critical', 'High', 'Medium', 'Low', 'Informational')),
                    cvss_version TEXT NOT NULL DEFAULT '4.0',
                    cvss_score REAL NOT NULL,
                    cvss_vector TEXT NOT NULL,
                    scoring_rationale TEXT NOT NULL,
                    cwe_id TEXT NOT NULL,
                    cwe_name TEXT NOT NULL,
                    owasp_id TEXT NOT NULL,
                    owasp_name TEXT NOT NULL,
                    owasp_version TEXT NOT NULL DEFAULT '2025',
                    affected_location TEXT NOT NULL,
                    affected_parameter TEXT DEFAULT '',
                    evidence_summary TEXT NOT NULL,
                    impact TEXT NOT NULL,
                    remediation TEXT NOT NULL,
                    reproduction_steps TEXT DEFAULT '',
                    references_json TEXT NOT NULL DEFAULT '[]',
                    discovery_source TEXT NOT NULL,
                    confidence TEXT NOT NULL CHECK(confidence IN ('High', 'Medium', 'Low')),
                    validation_status TEXT NOT NULL DEFAULT 'New'
                        CHECK(validation_status IN (
                            'New', 'Triaged', 'Needs Review', 'Confirmed', 'Assigned', 'In Progress',
                            'Remediation Required', 'Fixed', 'Retest Requested', 'Retested',
                            'False Positive', 'Accepted Risk'
                        )),
                    retest_status TEXT NOT NULL DEFAULT 'Not Retested',
                    assigned_to TEXT NOT NULL DEFAULT '',
                    due_date TEXT NOT NULL DEFAULT '',
                    remediation_notes TEXT NOT NULL DEFAULT '',
                    retest_requested_by TEXT NOT NULL DEFAULT '',
                    retest_requested_at TEXT NOT NULL DEFAULT '',
                    retest_result TEXT NOT NULL DEFAULT '',
                    verified_by TEXT NOT NULL DEFAULT '',
                    verified_at TEXT NOT NULL DEFAULT '',
                    risk_acceptance_reason TEXT NOT NULL DEFAULT '',
                    risk_accepted_by TEXT NOT NULL DEFAULT '',
                    risk_accepted_at TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
                )
                """
            )
            conn.execute(
                f"INSERT INTO findings_v12_tmp ({', '.join(base_cols)}) SELECT {', '.join(select_exprs)} FROM findings"
            )
            conn.execute("DROP TABLE findings")
            conn.execute("ALTER TABLE findings_v12_tmp RENAME TO findings")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_assessment ON findings(assessment_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(assessment_id, fingerprint)")
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.execute("PRAGMA foreign_keys = ON")


def get_connection(db_path: str | None = None) -> sqlite3.Connection:
    target = db_path or os.environ.get("AUDITPRO_DB_PATH") or DEFAULT_DB_PATH
    Path(target).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(target, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA_SQL)
    _migrate_schema(conn)
    return conn
