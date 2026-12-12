"""Evidence-based CWE, OWASP Top 10:2025, and OWASP API Security Top 10:2023 mappings."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MappingEntry:
    cwe_id: str
    cwe_name: str
    owasp_id: str
    owasp_name: str
    owasp_version: str
    mapping_source: str
    confidence: str
    default_cvss4: str


CWE_CATALOG: dict[str, MappingEntry] = {
    "CWE-89": MappingEntry(
        cwe_id="CWE-89",
        cwe_name="Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
        owasp_id="A03:2025",
        owasp_name="Injection",
        owasp_version="2025",
        mapping_source="MITRE CWE / OWASP Top 10:2025",
        confidence="High",
        default_cvss4="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N",
    ),
    "CWE-78": MappingEntry(
        cwe_id="CWE-78",
        cwe_name="Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
        owasp_id="A03:2025",
        owasp_name="Injection",
        owasp_version="2025",
        mapping_source="MITRE CWE / OWASP Top 10:2025",
        confidence="High",
        default_cvss4="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
    ),
    "CWE-79": MappingEntry(
        cwe_id="CWE-79",
        cwe_name="Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
        owasp_id="A03:2025",
        owasp_name="Injection",
        owasp_version="2025",
        mapping_source="MITRE CWE / OWASP Top 10:2025",
        confidence="High",
        default_cvss4="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N",
    ),
    "CWE-22": MappingEntry(
        cwe_id="CWE-22",
        cwe_name="Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
        owasp_id="A01:2025",
        owasp_name="Broken Access Control",
        owasp_version="2025",
        mapping_source="MITRE CWE / OWASP Top 10:2025",
        confidence="High",
        default_cvss4="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
    ),
    "CWE-502": MappingEntry(
        cwe_id="CWE-502",
        cwe_name="Deserialization of Untrusted Data",
        owasp_id="A08:2025",
        owasp_name="Software and Data Integrity Failures",
        owasp_version="2025",
        mapping_source="MITRE CWE / OWASP Top 10:2025",
        confidence="High",
        default_cvss4="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    ),
    "CWE-327": MappingEntry(
        cwe_id="CWE-327",
        cwe_name="Use of a Broken or Risky Cryptographic Algorithm",
        owasp_id="A02:2025",
        owasp_name="Cryptographic Failures",
        owasp_version="2025",
        mapping_source="MITRE CWE / OWASP Top 10:2025",
        confidence="High",
        default_cvss4="CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
    ),
    "CWE-798": MappingEntry(
        cwe_id="CWE-798",
        cwe_name="Use of Hard-coded Credentials",
        owasp_id="A07:2025",
        owasp_name="Identification and Authentication Failures",
        owasp_version="2025",
        mapping_source="MITRE CWE / OWASP Top 10:2025",
        confidence="High",
        default_cvss4="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
    ),
    "CWE-259": MappingEntry(
        cwe_id="CWE-259",
        cwe_name="Use of Hard-coded Password",
        owasp_id="A07:2025",
        owasp_name="Identification and Authentication Failures",
        owasp_version="2025",
        mapping_source="MITRE CWE / OWASP Top 10:2025",
        confidence="High",
        default_cvss4="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N",
    ),
    "CWE-94": MappingEntry(
        cwe_id="CWE-94",
        cwe_name="Improper Control of Generation of Code ('Code Injection')",
        owasp_id="A05:2025",
        owasp_name="Security Misconfiguration",
        owasp_version="2025",
        mapping_source="MITRE CWE / OWASP Top 10:2025",
        confidence="High",
        default_cvss4="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    ),
    "CWE-605": MappingEntry(
        cwe_id="CWE-605",
        cwe_name="Multiple Binds to the Same Port / All-Interface Exposure",
        owasp_id="A05:2025",
        owasp_name="Security Misconfiguration",
        owasp_version="2025",
        mapping_source="MITRE CWE / OWASP Top 10:2025",
        confidence="Medium",
        default_cvss4="CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
    ),
    "CWE-614": MappingEntry(
        cwe_id="CWE-614",
        cwe_name="Sensitive Cookie in HTTPS Session Without 'Secure' or 'HttpOnly' Attribute",
        owasp_id="A05:2025",
        owasp_name="Security Misconfiguration",
        owasp_version="2025",
        mapping_source="MITRE CWE / OWASP Top 10:2025",
        confidence="High",
        default_cvss4="CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
    ),
    "CWE-693": MappingEntry(
        cwe_id="CWE-693",
        cwe_name="Protection Mechanism Failure (Missing Security Headers)",
        owasp_id="A05:2025",
        owasp_name="Security Misconfiguration",
        owasp_version="2025",
        mapping_source="MITRE CWE / OWASP Top 10:2025",
        confidence="High",
        default_cvss4="CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
    ),
    "CWE-200": MappingEntry(
        cwe_id="CWE-200",
        cwe_name="Exposure of Sensitive Information to an Unauthorized Actor",
        owasp_id="A01:2025",
        owasp_name="Broken Access Control",
        owasp_version="2025",
        mapping_source="MITRE CWE / OWASP Top 10:2025",
        confidence="Medium",
        default_cvss4="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
    ),
    "CWE-209": MappingEntry(
        cwe_id="CWE-209",
        cwe_name="Generation of Error Message Containing Sensitive Information",
        owasp_id="A05:2025",
        owasp_name="Security Misconfiguration",
        owasp_version="2025",
        mapping_source="MITRE CWE / OWASP Top 10:2025",
        confidence="High",
        default_cvss4="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
    ),
    "CWE-352": MappingEntry(
        cwe_id="CWE-352",
        cwe_name="Cross-Site Request Forgery (CSRF)",
        owasp_id="A01:2025",
        owasp_name="Broken Access Control",
        owasp_version="2025",
        mapping_source="MITRE CWE / OWASP Top 10:2025",
        confidence="High",
        default_cvss4="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
    ),
    "CWE-918": MappingEntry(
        cwe_id="CWE-918",
        cwe_name="Server-Side Request Forgery (SSRF)",
        owasp_id="A10:2025",
        owasp_name="Server-Side Request Forgery (SSRF)",
        owasp_version="2025",
        mapping_source="MITRE CWE / OWASP Top 10:2025",
        confidence="High",
        default_cvss4="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:H/SI:N/SA:N",
    ),
    "CWE-639": MappingEntry(
        cwe_id="CWE-639",
        cwe_name="Authorization Bypass Through User-Controlled Key (BOLA / IDOR)",
        owasp_id="API1:2023",
        owasp_name="Broken Object Level Authorization",
        owasp_version="API-2023",
        mapping_source="MITRE CWE / OWASP API Security Top 10:2023",
        confidence="Medium",
        default_cvss4="CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
    ),
}


def resolve_cwe_mapping(cwe_id: str | int | None) -> MappingEntry:
    if cwe_id is None:
        return MappingEntry(
            cwe_id="CWE-UNMAPPED",
            cwe_name="Manual CWE Classification Required",
            owasp_id="UNMAPPED",
            owasp_name="Manual Review Required",
            owasp_version="2025",
            mapping_source="AuditPro Manual Review Queue",
            confidence="Low",
            default_cvss4="CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
        )

    normalized = str(cwe_id).strip().upper()
    if normalized.isdigit():
        normalized = f"CWE-{normalized}"
    elif not normalized.startswith("CWE-"):
        normalized = f"CWE-{normalized}"

    if normalized in CWE_CATALOG:
        return CWE_CATALOG[normalized]

    return MappingEntry(
        cwe_id=normalized,
        cwe_name=f"Unmapped Weakness ({normalized}) — Verify Manually",
        owasp_id="UNMAPPED",
        owasp_name="Manual Review Required",
        owasp_version="2025",
        mapping_source="AuditPro Fallback — Needs Manual Mapping",
        confidence="Low",
        default_cvss4="CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
    )
