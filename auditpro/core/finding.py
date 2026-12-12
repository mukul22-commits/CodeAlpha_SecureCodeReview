"""Standardized finding model, fingerprint deduplication, and validation workflow."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone

from auditpro.core.cvss import evaluate_cvss4
from auditpro.core.cwe_owasp import resolve_cwe_mapping
from auditpro.database import get_connection

VALID_STATUSES = (
    "New",
    "Needs Review",
    "Confirmed",
    "Remediation Required",
    "Fixed",
    "Retested",
    "False Positive",
    "Accepted Risk",
)

VALID_SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def compute_fingerprint(
    assessment_id: str,
    cwe_id: str,
    affected_location: str,
    affected_parameter: str,
    title: str,
) -> str:
    raw = f"{assessment_id}|{cwe_id.upper()}|{affected_location.strip()}|{affected_parameter.strip()}|{title.strip().lower()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def ingest_finding(
    *,
    assessment_id: str,
    title: str,
    category: str,
    description: str,
    cwe_id: str | int | None,
    affected_location: str,
    evidence_summary: str,
    impact: str,
    remediation: str,
    discovery_source: str,
    confidence: str = "Medium",
    scan_job_id: str = "",
    affected_parameter: str = "",
    cvss_vector: str | None = None,
    scoring_rationale: str = "",
    reproduction_steps: str = "",
    references: list[str] | None = None,
    validation_status: str = "New",
    db_path: str | None = None,
) -> tuple[str, bool]:
    """Insert or deduplicate a normalized finding. Returns (finding_id, created_new)."""
    mapping = resolve_cwe_mapping(cwe_id)
    vector = cvss_vector or mapping.default_cvss4
    cvss = evaluate_cvss4(vector, scoring_rationale)

    fp = compute_fingerprint(assessment_id, mapping.cwe_id, affected_location, affected_parameter, title)
    now = utc_now()

    conn = get_connection(db_path)
    try:
        existing = conn.execute(
            "SELECT id, evidence_summary, discovery_source FROM findings WHERE assessment_id = ? AND fingerprint = ?",
            (assessment_id, fp),
        ).fetchone()

        if existing:
            # Preserve distinct evidence without deleting previous data
            merged_evidence = existing["evidence_summary"]
            if evidence_summary and evidence_summary not in merged_evidence:
                merged_evidence = f"{merged_evidence}\n\n[Additional evidence from {discovery_source}]:\n{evidence_summary}"
            merged_source = existing["discovery_source"]
            if discovery_source not in merged_source:
                merged_source = f"{merged_source}, {discovery_source}"
            conn.execute(
                "UPDATE findings SET evidence_summary = ?, discovery_source = ?, updated_at = ? WHERE id = ?",
                (merged_evidence, merged_source, now, existing["id"]),
            )
            conn.commit()
            return existing["id"], False

        finding_id = f"FND-{uuid.uuid4().hex[:8].upper()}"
        conn.execute(
            """
            INSERT INTO findings (
                id, assessment_id, scan_job_id, fingerprint, title, category, description,
                severity, cvss_version, cvss_score, cvss_vector, scoring_rationale,
                cwe_id, cwe_name, owasp_id, owasp_name, owasp_version,
                affected_location, affected_parameter, evidence_summary, impact, remediation,
                reproduction_steps, references_json, discovery_source, confidence,
                validation_status, retest_status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                finding_id,
                assessment_id,
                scan_job_id,
                fp,
                title,
                category,
                description,
                cvss.severity,
                cvss.version,
                cvss.score,
                cvss.vector,
                cvss.rationale,
                mapping.cwe_id,
                mapping.cwe_name,
                mapping.owasp_id,
                mapping.owasp_name,
                mapping.owasp_version,
                affected_location,
                affected_parameter,
                evidence_summary,
                impact,
                remediation,
                reproduction_steps,
                json.dumps(references or []),
                discovery_source,
                confidence if confidence in ("High", "Medium", "Low") else "Medium",
                validation_status if validation_status in VALID_STATUSES else "New",
                "Not Retested",
                now,
                now,
            ),
        )
        conn.commit()
        return finding_id, True
    finally:
        conn.close()


def update_finding_status(
    finding_id: str,
    new_status: str,
    changed_by: str,
    reason: str = "",
    new_severity: str | None = None,
    db_path: str | None = None,
) -> bool:
    if new_status not in VALID_STATUSES:
        raise ValueError(f"Invalid finding status: {new_status}")
    if new_severity is not None and new_severity not in VALID_SEVERITIES:
        raise ValueError(f"Invalid severity: {new_severity}")

    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        if not row:
            return False

        now = utc_now()
        if row["validation_status"] != new_status:
            conn.execute(
                """
                INSERT INTO finding_history (finding_id, changed_by, field_name, old_value, new_value, reason, changed_at)
                VALUES (?, ?, 'validation_status', ?, ?, ?, ?)
                """,
                (finding_id, changed_by, row["validation_status"], new_status, reason, now),
            )
        retest_status = "Verified Fixed" if new_status == "Retested" else row["retest_status"]
        if new_severity and new_severity != row["severity"]:
            conn.execute(
                """
                INSERT INTO finding_history (finding_id, changed_by, field_name, old_value, new_value, reason, changed_at)
                VALUES (?, ?, 'severity', ?, ?, ?, ?)
                """,
                (finding_id, changed_by, row["severity"], new_severity, reason or "Manual severity adjustment", now),
            )

        conn.execute(
            "UPDATE findings SET validation_status = ?, severity = ?, retest_status = ?, updated_at = ? WHERE id = ?",
            (new_status, new_severity or row["severity"], retest_status, now, finding_id),
        )
        conn.commit()
        return True
    finally:
        conn.close()


def list_findings(assessment_id: str | None = None, db_path: str | None = None) -> list[dict]:
    conn = get_connection(db_path)
    try:
        if assessment_id:
            rows = conn.execute(
                "SELECT * FROM findings WHERE assessment_id = ? ORDER BY cvss_score DESC, created_at DESC",
                (assessment_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM findings ORDER BY cvss_score DESC, created_at DESC"
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()
