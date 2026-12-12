import unittest

from auditpro.core.cvss import evaluate_cvss4, parse_cvss4_vector
from auditpro.core.cwe_owasp import resolve_cwe_mapping


class TestCVSSAndMapping(unittest.TestCase):
    def test_official_first_cvss4_reference_vectors(self):
        # Official FIRST CVSS v4.0 reference scores
        cases = [
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0, "Critical", "CVSS-B"),
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3, "Critical", "CVSS-B"),
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 5.1, "Medium", "CVSS-B"),
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N", 7.1, "High", "CVSS-B"),
            ("CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 1.0, "Low", "CVSS-B"),
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U", 8.1, "High", "CVSS-BT"),
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/CR:M/IR:L/AR:L", 8.9, "High", "CVSS-BE"),
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P/CR:M/IR:M/AR:L", 8.0, "High", "CVSS-BTE"),
        ]
        for vec, expected_score, expected_sev, expected_nom in cases:
            res = evaluate_cvss4(vec, "Official vector validation")
            self.assertEqual(res.version, "4.0")
            self.assertAlmostEqual(res.score, expected_score, places=1, msg=f"Vector mismatch for {vec}")
            self.assertEqual(res.severity, expected_sev)
            self.assertEqual(res.nomenclature, expected_nom)

    def test_zero_impact_is_informational(self):
        vec = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
        res = evaluate_cvss4(vec)
        self.assertEqual(res.score, 0.0)
        self.assertEqual(res.severity, "Informational")
        self.assertEqual(res.macrovector, "NONE")

    def test_invalid_cvss4_vector_rejected(self):
        for bad in (
            "CVSS:3.1/AV:N/AC:L",
            "CVSS:4.0/AV:Z/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
            "CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",  # wrong metric order
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N",  # missing SA
        ):
            with self.assertRaises(ValueError, msg=f"Expected rejection for {bad}"):
                parse_cvss4_vector(bad)

    def test_cwe_and_owasp_mapping(self):
        m = resolve_cwe_mapping(89)
        self.assertEqual(m.cwe_id, "CWE-89")
        self.assertEqual(m.owasp_id, "A03:2025")
        self.assertEqual(m.confidence, "High")

        unknown = resolve_cwe_mapping(99999)
        self.assertEqual(unknown.owasp_id, "UNMAPPED")
        self.assertEqual(unknown.confidence, "Low")


if __name__ == "__main__":
    unittest.main()
