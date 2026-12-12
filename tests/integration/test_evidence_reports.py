import json
import os
import tempfile
import unittest
from pathlib import Path

from auditpro.cli import main as cli_main
from auditpro.core.assessment import create_assessment
from auditpro.core.finding import ingest_finding
from auditpro.database import get_connection
from auditpro.evidence.storage import store_evidence, verify_evidence_integrity
from auditpro.reports.html_report import generate_html_report, generate_json_report
from auditpro.reports.pdf_report import generate_pdf_report


class TestEvidenceAndReports(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp_dir.name, "test.db")
        self.ev_dir = os.path.join(self.tmp_dir.name, "evidence")
        self.rep_dir = os.path.join(self.tmp_dir.name, "reports")
        self.aid = create_assessment(
            name="Integration Test Engagement <script>alert(1)</script>",
            target_name="Lab Target",
            target_url="http://127.0.0.1:3000/lab",
            target_owner="Mukul",
            assessor="Mukul",
            authorization_status="Authorized",
            authorized_by="Mukul",
            scope_rules=[{"rule_type": "url", "pattern": "http://127.0.0.1:3000/lab", "allow_active": False}],
            db_path=self.db_path,
        )
        ingest_finding(
            assessment_id=self.aid,
            title="Reflected XSS <img src=x onerror=alert(1)>",
            category="XSS",
            description="Unescaped output\x00\x07",
            cwe_id="CWE-79",
            affected_location="/search",
            evidence_summary="Authorization: Bearer secretToken12345\nAuthorization: Basic dXNlcjpwYXNz\nCookie: session=abc999\neyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            impact="Script execution",
            remediation="Use autoescaping",
            discovery_source="Manual",
            validation_status="Confirmed",
            db_path=self.db_path,
        )

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_evidence_storage_redaction_magic_bytes_symlinks_and_integrity(self):
        raw = b"Authorization: Bearer super_secret_jwt_123\nAuthorization: Basic dGVzdDp0ZXN0\npassword=MySecret99\nuser@example.com"
        ev = store_evidence(
            assessment_id=self.aid,
            title="HTTP Trace",
            evidence_type="HTTP Request",
            filename="../../evil_trace.txt",
            content_bytes=raw,
            uploaded_by="analyst",
            evidence_root=self.ev_dir,
            db_path=self.db_path,
        )
        self.assertNotIn("super_secret_jwt_123", ev["redacted_preview"])
        self.assertNotIn("dGVzdDp0ZXN0", ev["redacted_preview"])
        self.assertNotIn("MySecret99", ev["redacted_preview"])
        self.assertNotIn("user@example.com", ev["redacted_preview"])

        ok, digest = verify_evidence_integrity(ev["id"], evidence_root=self.ev_dir, db_path=self.db_path)
        self.assertTrue(ok)
        self.assertEqual(digest, ev["sha256_hash"])

        # Tampering breaks SHA-256 verification
        Path(ev["stored_path"]).write_bytes(b"tampered content")
        ok2, msg2 = verify_evidence_integrity(ev["id"], evidence_root=self.ev_dir, db_path=self.db_path)
        self.assertFalse(ok2)
        self.assertIn("mismatch", msg2.lower())

        # Symlink target rejected during verification
        outside_file = Path(self.tmp_dir.name) / "outside.txt"
        outside_file.write_text("outside", encoding="utf-8")
        sym_path = Path(ev["stored_path"])
        sym_path.unlink()
        os.symlink(outside_file, sym_path)
        ok_sym, msg_sym = verify_evidence_integrity(ev["id"], evidence_root=self.ev_dir, db_path=self.db_path)
        self.assertFalse(ok_sym)
        self.assertIn("symlink", msg_sym.lower())

        # DB stored_path escaping vault root rejected
        conn = get_connection(self.db_path)
        conn.execute("UPDATE evidence_items SET stored_path = ? WHERE id = ?", (str(outside_file), ev["id"]))
        conn.commit()
        conn.close()
        ok_esc, msg_esc = verify_evidence_integrity(ev["id"], evidence_root=self.ev_dir, db_path=self.db_path)
        self.assertFalse(ok_esc)
        self.assertIn("escapes", msg_esc.lower())

        # Magic-byte validation rejects fake PNG & NUL-byte text
        with self.assertRaises(ValueError):
            store_evidence(
                assessment_id=self.aid,
                title="Fake PNG",
                evidence_type="Screenshot",
                filename="fake.png",
                content_bytes=b"NOT_A_PNG",
                uploaded_by="analyst",
                evidence_root=self.ev_dir,
                db_path=self.db_path,
            )
        with self.assertRaises(ValueError):
            store_evidence(
                assessment_id=self.aid,
                title="Null Text",
                evidence_type="Log",
                filename="null.txt",
                content_bytes=b"abc\x00def",
                uploaded_by="analyst",
                evidence_root=self.ev_dir,
                db_path=self.db_path,
            )
        # Valid PNG header accepted
        png_ev = store_evidence(
            assessment_id=self.aid,
            title="Real PNG",
            evidence_type="Screenshot",
            filename="valid.png",
            content_bytes=b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
            uploaded_by="analyst",
            evidence_root=self.ev_dir,
            db_path=self.db_path,
        )
        self.assertTrue(Path(png_ev["stored_path"]).is_file())

    def test_html_pdf_json_report_generation_and_escaping(self):
        html_res = generate_html_report(self.aid, self.rep_dir, db_path=self.db_path)
        html_text = Path(html_res["path"]).read_text(encoding="utf-8")
        self.assertIn("AUDITPRO SECURITY ASSESSMENT REPORT", html_text)
        self.assertIn("[REDACTED_BEARER_TOKEN]", html_text)
        self.assertIn("[REDACTED_BASIC_AUTH]", html_text)
        self.assertIn("[REDACTED_JWT]", html_text)
        self.assertNotIn("secretToken12345", html_text)
        self.assertNotIn("<script>alert(1)</script>", html_text)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_text)

        pdf_res = generate_pdf_report(self.aid, self.rep_dir, db_path=self.db_path)
        pdf_bytes = Path(pdf_res["path"]).read_bytes()
        self.assertTrue(pdf_bytes.startswith(b"%PDF-1.4"))
        self.assertIn(b"%%EOF", pdf_bytes)
        self.assertNotIn(b"\x07", pdf_bytes)

        json_res = generate_json_report(self.aid, self.rep_dir, db_path=self.db_path)
        self.assertTrue(Path(json_res["path"]).is_file())

    def test_cli_commands_including_findings_create_and_import_bandit(self):
        self.assertEqual(cli_main(["--db", self.db_path, "doctor"]), 0)
        self.assertEqual(cli_main(["--db", self.db_path, "findings", "list", "--assessment-id", self.aid]), 0)
        self.assertEqual(
            cli_main([
                "--db", self.db_path,
                "findings", "create",
                "--assessment-id", self.aid,
                "--title", "Manual BOLA Finding",
                "--category", "Broken Access Control",
                "--cwe-id", "CWE-639",
                "--affected-location", "/api/orders/42",
                "--description", "Cross-tenant read",
                "--evidence-summary", "GET /api/orders/42 -> 200 OK",
                "--impact", "Data leak",
                "--remediation", "Enforce ownership check",
                "--cvss-vector", "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
            ]),
            0,
        )
        baseline_file = Path("reports/bandit_vulnerable_baseline.json")
        if baseline_file.is_file():
            self.assertEqual(
                cli_main([
                    "--db", self.db_path,
                    "findings", "import-bandit",
                    "--assessment-id", self.aid,
                    "--file", str(baseline_file),
                ]),
                0,
            )
        # Nonexistent assessment fails cleanly with code 2
        self.assertEqual(
            cli_main(["--db", self.db_path, "report", "--assessment-id", "ASM-MISSING", "--format", "json", "--output-dir", self.rep_dir]),
            2,
        )


if __name__ == "__main__":
    unittest.main()
