"""Assessment lifecycle & authorization management."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from auditpro.database import get_connection

ASSESSMENT_STATUSES = (
    "Draft",
    "Awaiting Authorization",
    "Authorized",
    "In Progress",
    "Validation Pending",
    "Completed",
    "Archived",
)


def create_assessment(
    *,
    name: str,
    target_name: str,
    target_url: str,
    target_owner: str,
    assessor: str,
    methodology: str = "OWASP WSTG v4.2 + Static Analysis",
    testing_window: str = "09:00-18:00 UTC",
    permitted_methods: str = "SAST, Passive DAST, Manual Validation",
    expires_days: int = 30,
    authorization_status: str = "Draft",
    authorized_by: str = "",
    scope_rules: list[dict] | None = None,
    db_path: str | None = None,
) -> str:
    if authorization_status not in ASSESSMENT_STATUSES:
        raise ValueError(f"Invalid assessment status: {authorization_status}")

    now_dt = datetime.now(timezone.utc)
    now = now_dt.isoformat()
    expires_at = (now_dt + timedelta(days=expires_days)).isoformat()
    assessment_id = f"ASM-{uuid.uuid4().hex[:8].upper()}"
    auth_at = now if authorization_status in ("Authorized", "In Progress") and authorized_by else ""

    conn = get_connection(db_path)
    try:
        conn.execute(
            """
            INSERT INTO assessments (
                id, name, target_name, target_url, target_owner, authorization_status,
                status, methodology, assessor, authorized_by, authorized_at,
                expires_at, testing_window, permitted_methods, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                assessment_id,
                name,
                target_name,
                target_url,
                target_owner,
                authorization_status,
                authorization_status,
                methodology,
                assessor,
                authorized_by,
                auth_at,
                expires_at,
                testing_window,
                permitted_methods,
                now,
                now,
            ),
        )
        for rule in scope_rules or []:
            conn.execute(
                """
                INSERT INTO scope_rules (assessment_id, rule_type, pattern, allow_active, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    assessment_id,
                    rule["rule_type"],
                    rule["pattern"],
                    1 if rule.get("allow_active") else 0,
                    now,
                ),
            )
        conn.commit()
        return assessment_id
    finally:
        conn.close()


def authorize_assessment(assessment_id: str, authorized_by: str, db_path: str | None = None) -> bool:
    now = datetime.now(timezone.utc).isoformat()
    conn = get_connection(db_path)
    try:
        cur = conn.execute(
            """
            UPDATE assessments
            SET authorization_status = 'Authorized', status = 'Authorized',
                authorized_by = ?, authorized_at = ?, updated_at = ?
            WHERE id = ?
            """,
            (authorized_by, now, now, assessment_id),
        )
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()
