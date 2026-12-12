import os
import sqlite3
import tempfile
import unittest

from auditpro.core.finding import update_finding_status
from auditpro.database import get_connection


class TestV12SchemaMigration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".db")
        self.tmp.close()
        self.db_path = self.tmp.name

        # Build legacy v1.1 schema without v1.2 columns or Triaged/Retest Requested CHECK values
        conn = sqlite3.connect(self.db_path)
        conn.executescript(
            """
            CREATE TABLE assessments (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                target_name TEXT NOT NULL,
                target_url TEXT NOT NULL,
                target_owner TEXT NOT NULL DEFAULT '',
                authorization_status TEXT NOT NULL DEFAULT 'Draft',
                status TEXT NOT NULL DEFAULT 'Draft',
                methodology TEXT NOT NULL DEFAULT 'OWASP WSTG',
                assessor TEXT NOT NULL DEFAULT '',
                authorized_by TEXT NOT NULL DEFAULT '',
                authorized_at TEXT NOT NULL DEFAULT '',
                expires_at TEXT NOT NULL DEFAULT '',
                testing_window TEXT NOT NULL DEFAULT '',
                permitted_methods TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE findings (
                id TEXT PRIMARY KEY,
                assessment_id TEXT NOT NULL,
                scan_job_id TEXT NOT NULL DEFAULT '',
                fingerprint TEXT NOT NULL,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                description TEXT NOT NULL,
                severity TEXT NOT NULL,
                cvss_version TEXT NOT NULL DEFAULT '4.0',
                cvss_score REAL NOT NULL DEFAULT 0.0,
                cvss_vector TEXT NOT NULL DEFAULT '',
                scoring_rationale TEXT NOT NULL DEFAULT '',
                cwe_id TEXT NOT NULL,
                cwe_name TEXT NOT NULL DEFAULT '',
                owasp_id TEXT NOT NULL,
                owasp_name TEXT NOT NULL DEFAULT '',
                owasp_version TEXT NOT NULL DEFAULT '2025',
                affected_location TEXT NOT NULL,
                affected_parameter TEXT NOT NULL DEFAULT '',
                evidence_summary TEXT NOT NULL DEFAULT '',
                impact TEXT NOT NULL DEFAULT '',
                remediation TEXT NOT NULL DEFAULT '',
                reproduction_steps TEXT NOT NULL DEFAULT '',
                references_json TEXT NOT NULL DEFAULT '[]',
                discovery_source TEXT NOT NULL DEFAULT 'Manual',
                confidence TEXT NOT NULL DEFAULT 'Medium',
                validation_status TEXT NOT NULL DEFAULT 'Needs Review' CHECK(validation_status IN ('New','Needs Review','Confirmed','Remediation Required','Fixed','Retested','False Positive','Accepted Risk')),
                retest_status TEXT NOT NULL DEFAULT 'Not Retested',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
            );
            CREATE TABLE finding_history (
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
            INSERT INTO assessments (id, name, target_name, target_url, authorization_status, status, created_at, updated_at)
            VALUES ('ASM-LEGACY-1', 'Legacy Assessment', 'Lab', 'http://127.0.0.1:3000/lab', 'Authorized', 'In Progress', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
            INSERT INTO findings (id, assessment_id, fingerprint, title, category, description, severity, cvss_score, cwe_id, owasp_id, affected_location, validation_status, created_at, updated_at)
            VALUES ('FND-LEGACY-1', 'ASM-LEGACY-1', 'fp-123', 'Legacy XSS', 'XSS', 'Reflected XSS', 'Medium', 5.3, 'CWE-79', 'A03:2025', '/search', 'Needs Review', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
            INSERT INTO finding_history (finding_id, changed_by, field_name, old_value, new_value, reason, changed_at)
            VALUES ('FND-LEGACY-1', 'admin', 'validation_status', 'New', 'Needs Review', 'Initial triage', '2026-01-01T00:01:00Z');
            """
        )
        conn.commit()
        conn.close()

    def tearDown(self):
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def test_v11_to_v12_migration_preserves_rows_and_expands_lifecycle(self):
        with get_connection(self.db_path) as conn:
            asm = conn.execute("SELECT * FROM assessments WHERE id = 'ASM-LEGACY-1'").fetchone()
            self.assertIsNotNone(asm)
            self.assertEqual(asm["asset_criticality"], "")
            self.assertEqual(asm["exposure_context"], "")

            fnd = conn.execute("SELECT * FROM findings WHERE id = 'FND-LEGACY-1'").fetchone()
            self.assertIsNotNone(fnd)
            self.assertEqual(fnd["assigned_to"], "")
            self.assertEqual(fnd["due_date"], "")

            hist_cnt = conn.execute("SELECT COUNT(*) AS c FROM finding_history WHERE finding_id = 'FND-LEGACY-1'").fetchone()["c"]
            self.assertEqual(hist_cnt, 1)

        # Verify new v1.2 lifecycle statuses are accepted by CHECK constraint
        self.assertTrue(update_finding_status("FND-LEGACY-1", "Triaged", "tester", "Triage started", db_path=self.db_path))
        self.assertTrue(update_finding_status("FND-LEGACY-1", "Retest Requested", "tester", "Patch deployed", db_path=self.db_path))


if __name__ == "__main__":
    unittest.main()
