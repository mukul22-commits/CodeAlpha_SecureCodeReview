import http.server
import os
import tempfile
import threading
import unittest
from unittest.mock import patch

from auditpro.core.assessment import create_assessment
from auditpro.core.scope import validate_target_in_scope
from auditpro.scanners.zap import passive_http_scan


class _RedirectHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.send_response(302)
        self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
        self.end_headers()

    def log_message(self, format, *args):  # noqa: A002
        pass


class TestScopeAndSSRF(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".db")
        self.tmp.close()
        self.db_path = self.tmp.name

    def tearDown(self):
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def test_authorized_local_lab_allowed_passive_only(self):
        aid = create_assessment(
            name="Local Lab",
            target_name="Lab",
            target_url="http://127.0.0.1:3000/lab/vulnerable",
            target_owner="Mukul",
            assessor="Mukul",
            authorization_status="Authorized",
            authorized_by="Mukul",
            scope_rules=[
                {"rule_type": "url", "pattern": "http://127.0.0.1:3000/lab", "allow_active": False},
                {"rule_type": "exclude", "pattern": "http://127.0.0.1:3000/lab/admin"},
            ],
            db_path=self.db_path,
        )
        ok_res = validate_target_in_scope("http://127.0.0.1:3000/lab/vulnerable", aid, "passive", self.db_path)
        self.assertTrue(ok_res.allowed)

        act_res = validate_target_in_scope("http://127.0.0.1:3000/lab/vulnerable", aid, "active", self.db_path)
        self.assertFalse(act_res.allowed)

        excl_res = validate_target_in_scope("http://127.0.0.1:3000/lab/admin", aid, "passive", self.db_path)
        self.assertFalse(excl_res.allowed)

        # Path boundary confusion: /lab-other must NOT match /lab
        boundary_res = validate_target_in_scope("http://127.0.0.1:3000/lab-other", aid, "passive", self.db_path)
        self.assertFalse(boundary_res.allowed)

    def test_url_prefix_domain_confusion_and_port_mismatch_blocked(self):
        aid = create_assessment(
            name="Public App Scope",
            target_name="App",
            target_url="https://example.com/api",
            target_owner="Owner",
            assessor="Tester",
            authorization_status="Authorized",
            authorized_by="Admin",
            scope_rules=[{"rule_type": "url", "pattern": "https://example.com", "allow_active": False}],
            db_path=self.db_path,
        )
        with patch("auditpro.core.scope._resolve_host_ips", return_value=["93.184.216.34"]):
            self.assertTrue(validate_target_in_scope("https://example.com/api/v1", aid, "passive", self.db_path).allowed)
            # Hostname prefix lookalike bypass blocked
            self.assertFalse(validate_target_in_scope("https://example.com.attacker.com/api", aid, "passive", self.db_path).allowed)
            # Non-matching port blocked
            self.assertFalse(validate_target_in_scope("https://example.com:8443/api", aid, "passive", self.db_path).allowed)
            # Scheme mismatch blocked
            self.assertFalse(validate_target_in_scope("http://example.com/api", aid, "passive", self.db_path).allowed)

    def test_ssrf_obfuscated_ips_ipv6_mapped_and_rebinding_blocked(self):
        aid = create_assessment(
            name="Auth Scope",
            target_name="Lab",
            target_url="http://127.0.0.1:3000/lab",
            target_owner="Mukul",
            assessor="Mukul",
            authorization_status="Authorized",
            authorized_by="Mukul",
            scope_rules=[
                {"rule_type": "ip_cidr", "pattern": "127.0.0.0/8", "allow_active": True},
                {"rule_type": "domain", "pattern": "rebind.example.org", "allow_active": False},
            ],
            db_path=self.db_path,
        )
        for bad_url in (
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal./",
            "http://0x7f000001/admin",
            "http://0x7f.0.0.1/admin",
            "http://127.0.0.01/admin",
            "http://0177.0.0.1/admin",
            "http://2130706433/admin",
            "http://[::ffff:169.254.169.254]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[fe80::1]/",
            "http://[fe80::1%eth0]/",
            "http://0.0.0.0/",
            "http://100.64.0.1/",
            "http://127.0.0.1@evil.example/",
            "file:///etc/passwd",
        ):
            res = validate_target_in_scope(bad_url, aid, "passive", self.db_path)
            self.assertFalse(res.allowed, f"Expected block for {bad_url}")

        # DNS rebinding: public domain resolves to private/loopback or metadata IP -> blocked
        for rebound_ip in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "::ffff:169.254.169.254"):
            with patch("auditpro.core.scope._resolve_host_ips", return_value=[rebound_ip]):
                res = validate_target_in_scope("https://rebind.example.org/", aid, "passive", self.db_path)
                self.assertFalse(res.allowed, f"Expected DNS rebinding block for IP {rebound_ip}")

    def test_draft_and_expired_scope_rejected(self):
        aid_draft = create_assessment(
            name="Draft",
            target_name="Lab",
            target_url="http://127.0.0.1:3000/lab",
            target_owner="Mukul",
            assessor="Mukul",
            authorization_status="Draft",
            scope_rules=[{"rule_type": "url", "pattern": "http://127.0.0.1:3000/lab", "allow_active": True}],
            db_path=self.db_path,
        )
        self.assertFalse(validate_target_in_scope("http://127.0.0.1:3000/lab", aid_draft, "passive", self.db_path).allowed)

        aid_exp = create_assessment(
            name="Expired",
            target_name="Lab",
            target_url="http://127.0.0.1:3000/lab",
            target_owner="Mukul",
            assessor="Mukul",
            authorization_status="Authorized",
            authorized_by="Mukul",
            expires_days=-1,
            scope_rules=[{"rule_type": "url", "pattern": "http://127.0.0.1:3000/lab", "allow_active": False}],
            db_path=self.db_path,
        )
        self.assertFalse(validate_target_in_scope("http://127.0.0.1:3000/lab", aid_exp, "passive", self.db_path).allowed)

    def test_passive_scan_does_not_follow_redirects_to_metadata(self):
        server = http.server.HTTPServer(("127.0.0.1", 0), _RedirectHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            aid = create_assessment(
                name="Redirect Test",
                target_name="Local",
                target_url=f"http://127.0.0.1:{port}/start",
                target_owner="Tester",
                assessor="Tester",
                authorization_status="Authorized",
                authorized_by="Admin",
                scope_rules=[{"rule_type": "url", "pattern": f"http://127.0.0.1:{port}", "allow_active": False}],
                db_path=self.db_path,
            )
            res = passive_http_scan(f"http://127.0.0.1:{port}/start", aid, db_path=self.db_path)
            self.assertEqual(res.summary.get("http_status"), 302)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
