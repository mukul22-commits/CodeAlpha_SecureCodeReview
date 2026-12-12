import json
import os
import tempfile
import unittest
from pathlib import Path

from auditpro.core.assessment import create_assessment
from auditpro.core.finding import ingest_finding, list_findings, update_finding_status
from auditpro.scanners.bandit import parse_bandit_results
from auditpro.scanners.builtin_sast import run_builtin_sast
from auditpro.scanners.gitleaks import parse_gitleaks_results
from auditpro.scanners.semgrep import parse_semgrep_results


class TestScannersAndFindings(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".db")
        self.tmp.close()
        self.db_path = self.tmp.name
        self.aid = create_assessment(
            name="SAST Verification",
            target_name="Lab",
            target_url="http://127.0.0.1:3000/lab",
            target_owner="Mukul",
            assessor="Mukul",
            authorization_status="Authorized",
            authorized_by="Mukul",
            db_path=self.db_path,
        )

    def tearDown(self):
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def test_builtin_sast_detects_vulnerable_lab_and_clean_fixed_lab(self):
        vuln_res = run_builtin_sast("lab/vulnerable_app.py", self.aid, db_path=self.db_path)
        self.assertEqual(vuln_res.status, "completed_with_findings")
        self.assertGreaterEqual(vuln_res.findings_count, 6)

        aid_fixed = create_assessment(
            name="Fixed Lab",
            target_name="Fixed",
            target_url="http://127.0.0.1:3000/lab/fixed",
            target_owner="Mukul",
            assessor="Mukul",
            authorization_status="Authorized",
            authorized_by="Mukul",
            db_path=self.db_path,
        )
        fixed_res = run_builtin_sast("lab/fixed_app.py", aid_fixed, db_path=self.db_path)
        self.assertEqual(fixed_res.status, "completed_clean")
        self.assertEqual(fixed_res.findings_count, 0)

    def test_bandit_baseline_json_ingestion(self):
        baseline_file = Path("reports/bandit_vulnerable_baseline.json")
        if baseline_file.is_file():
            payload = json.loads(baseline_file.read_text(encoding="utf-8"))
            fids = parse_bandit_results(payload, self.aid, db_path=self.db_path)
            self.assertEqual(len(fids), 13)

    def test_semgrep_and_gitleaks_parsers(self):
        semgrep_fixture = {
            "results": [
                {
                    "check_id": "python.lang.security.audit.md5",
                    "path": "app.py",
                    "start": {"line": 12},
                    "extra": {"message": "MD5 detected", "lines": "hashlib.md5(x)", "metadata": {"cwe": ["CWE-327: Weak Hash"], "confidence": "HIGH"}},
                }
            ]
        }
        gitleaks_fixture = [{"RuleID": "generic-api-key", "File": "config.py", "StartLine": 4, "Description": "Hardcoded API key"}]
        self.assertEqual(len(parse_semgrep_results(semgrep_fixture, self.aid, db_path=self.db_path)), 1)
        self.assertEqual(len(parse_gitleaks_results(gitleaks_fixture, self.aid, db_path=self.db_path)), 1)

    def test_deduplication_and_workflow_transitions(self):
        fid1, created1 = ingest_finding(
            assessment_id=self.aid,
            title="SQL Injection",
            category="Injection",
            description="Test SQLi",
            cwe_id="CWE-89",
            affected_location="app.py:10",
            evidence_summary="Payload A",
            impact="DB bypass",
            remediation="Parameterize",
            discovery_source="Bandit",
            db_path=self.db_path,
        )
        fid2, created2 = ingest_finding(
            assessment_id=self.aid,
            title="SQL Injection",
            category="Injection",
            description="Test SQLi",
            cwe_id="CWE-89",
            affected_location="app.py:10",
            evidence_summary="Payload B",
            impact="DB bypass",
            remediation="Parameterize",
            discovery_source="Semgrep",
            db_path=self.db_path,
        )
        self.assertTrue(created1)
        self.assertFalse(created2)
        self.assertEqual(fid1, fid2)

        items = list_findings(self.aid, db_path=self.db_path)
        self.assertIn("Payload A", items[0]["evidence_summary"])
        self.assertIn("Payload B", items[0]["evidence_summary"])

        self.assertTrue(update_finding_status(fid1, "Confirmed", "analyst", "Reproduced locally", db_path=self.db_path))
        self.assertTrue(update_finding_status(fid1, "Retested", "analyst", "Verified patch", new_severity="Medium", db_path=self.db_path))
        updated = list_findings(self.aid, db_path=self.db_path)[0]
        self.assertEqual(updated["validation_status"], "Retested")
        self.assertEqual(updated["retest_status"], "Verified Fixed")
        self.assertEqual(updated["severity"], "Medium")


if __name__ == "__main__":
    unittest.main()
