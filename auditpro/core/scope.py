"""Centralized authorization, scope enforcement, and SSRF protection."""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlparse

from auditpro.database import get_connection

CLOUD_METADATA_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
    "100.100.100.200",
    "fd00:ec2::254",
}

ALT_IP_RE = re.compile(r"^(0x[0-9a-f]+|0[0-7]+|\d+)$", re.IGNORECASE)
HEX_OCTET_RE = re.compile(r"^0x[0-9a-f]+$", re.IGNORECASE)
OCTAL_OCTET_RE = re.compile(r"^0[0-7]+$")
CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
BENCHMARK_NETWORK = ipaddress.ip_network("198.18.0.0/15")
AWS_IPV6_METADATA = ipaddress.ip_address("fd00:ec2::254")


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    reason: str
    normalized_target: str
    resolved_ips: list[str]
    is_local_lab: bool


def _unwrap_ip(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    ip_obj = ipaddress.ip_address(ip_str)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def _normalize_host(raw_host: str) -> str:
    host = raw_host.strip().rstrip(".").lower()
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    try:
        return host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return ""


def _is_cloud_metadata(host: str, ip_str: str | None = None) -> bool:
    norm_host = host.rstrip(".").lower()
    if norm_host in CLOUD_METADATA_HOSTS:
        return True
    if ip_str:
        try:
            ip_obj = _unwrap_ip(ip_str)
            if ip_obj == AWS_IPV6_METADATA:
                return True
            if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in ipaddress.ip_network("169.254.0.0/16"):
                return True
            if ip_obj.is_link_local:
                return True
        except ValueError:
            pass
    return False


def _is_always_blocked_ip(ip_str: str) -> tuple[bool, str]:
    try:
        ip_obj = _unwrap_ip(ip_str)
    except ValueError:
        return True, f"Unparseable resolved IP '{ip_str}'"

    if _is_cloud_metadata("", str(ip_obj)):
        return True, f"Resolved IP {ip_str} is a blocked link-local/metadata address"
    if ip_obj.is_unspecified:
        return True, f"Resolved IP {ip_str} is an unspecified wildcard address (0.0.0.0/::)"
    if ip_obj.is_multicast:
        return True, f"Resolved IP {ip_str} is a blocked multicast address"
    if ip_obj.is_reserved:
        return True, f"Resolved IP {ip_str} is a blocked reserved address"
    if isinstance(ip_obj, ipaddress.IPv4Address) and (ip_obj in CGNAT_NETWORK or ip_obj in BENCHMARK_NETWORK):
        return True, f"Resolved IP {ip_str} is in a blocked carrier/benchmark network"
    return False, ""


def _validate_url_syntax(raw_url: str) -> tuple[bool, str, str, int | None]:
    if not isinstance(raw_url, str) or not raw_url.strip():
        return False, "Empty target URL", "", None

    candidate = raw_url.strip()
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in candidate):
        return False, "Target URL must not contain whitespace or control characters", "", None

    try:
        parsed = urlparse(candidate)
    except ValueError:
        return False, "Malformed target URL", "", None

    if parsed.scheme.lower() not in ("http", "https"):
        return False, f"Unsupported URL scheme '{parsed.scheme}'; only http/https allowed", "", None

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return False, "URL userinfo (@) is rejected to prevent host confusion", "", None

    if "%" in (parsed.hostname or "") or "%" in parsed.netloc:
        return False, "IPv6 zone IDs and percent-encoded hostnames are rejected", "", None

    host = _normalize_host(parsed.hostname or "")
    if not host:
        return False, "Target URL has no valid hostname", "", None

    try:
        parsed_ip = ipaddress.ip_address(host)
        if isinstance(parsed_ip, ipaddress.IPv6Address) and parsed_ip.ipv4_mapped is not None:
            return False, "IPv4-mapped IPv6 addresses are rejected", "", None
    except ValueError:
        pass

    # Reject alternate IPv4 integer/hex/octal obfuscations
    if ALT_IP_RE.match(host):
        return False, "Numeric/hex/octal alternate IP representations are rejected", "", None
    if "." in host and any(HEX_OCTET_RE.match(p) or OCTAL_OCTET_RE.match(p) for p in host.split(".")):
        return False, "Obfuscated IPv4 octets (hex/octal) are rejected", "", None

    return True, "ok", host, parsed.port


def _resolve_host_ips(host: str) -> list[str]:
    try:
        ip_obj = _unwrap_ip(host)
        return [str(ip_obj)]
    except ValueError:
        pass

    ips: list[str] = []
    try:
        infos = socket.getaddrinfo(host, None)
        for info in infos:
            raw_addr = info[4][0].split("%", 1)[0]
            norm_ip = str(_unwrap_ip(raw_addr))
            if norm_ip not in ips:
                ips.append(norm_ip)
    except OSError:
        return []
    return ips


def _ip_matches_rule(ip_str: str, rule_pattern: str) -> bool:
    try:
        ip_obj = _unwrap_ip(ip_str)
        if "/" in rule_pattern:
            net = ipaddress.ip_network(rule_pattern, strict=False)
            return ip_obj in net
        return ip_obj == _unwrap_ip(rule_pattern)
    except ValueError:
        return False


def _domain_matches(host: str, pattern: str) -> bool:
    p = _normalize_host(pattern)
    if not p:
        return False
    if p.startswith("*."):
        suffix = p[1:]  # '.example.com'
        return host.endswith(suffix) and len(host) > len(suffix)
    return host == p


def _effective_port(parsed) -> int:
    if parsed.port is not None:
        return parsed.port
    return 443 if parsed.scheme.lower() == "https" else 80


def _url_rule_matches(target_parsed, target_host: str, pattern: str) -> bool:
    try:
        pat_parsed = urlparse(pattern.strip())
    except ValueError:
        return False
    if pat_parsed.scheme.lower() != target_parsed.scheme.lower():
        return False
    pat_host = _normalize_host(pat_parsed.hostname or "")
    if not pat_host or pat_host != target_host:
        return False
    if _effective_port(pat_parsed) != _effective_port(target_parsed):
        return False
    pat_path = pat_parsed.path or "/"
    t_path = target_parsed.path or "/"
    if pat_path == "/":
        return True
    base = pat_path.rstrip("/")
    return t_path == base or t_path == pat_path or t_path.startswith(base + "/")


def _rule_explicitly_targets_private_or_loopback(rule_type: str, pattern: str, resolved_ips: list[str]) -> bool:
    pat = pattern.strip().lower()
    if rule_type == "url":
        try:
            p = urlparse(pat)
            h = _normalize_host(p.hostname or "")
            if h in ("127.0.0.1", "localhost", "::1"):
                return True
            try:
                ip_obj = _unwrap_ip(h)
                return bool(ip_obj.is_loopback or ip_obj.is_private)
            except ValueError:
                return False
        except ValueError:
            return False
    if rule_type == "ip_cidr":
        return bool(resolved_ips and all(_ip_matches_rule(ip, pat) for ip in resolved_ips))
    if rule_type == "domain":
        return _normalize_host(pat) == "localhost"
    return False


def validate_target_in_scope(
    target_url: str,
    assessment_id: str,
    scan_mode: str = "passive",
    db_path: str | None = None,
) -> ScopeDecision:
    ok, msg, host, port = _validate_url_syntax(target_url)
    if not ok:
        return ScopeDecision(False, msg, target_url, [], False)

    if _is_cloud_metadata(host):
        return ScopeDecision(False, "Cloud metadata endpoints are unconditionally blocked", target_url, [], False)

    resolved_ips = _resolve_host_ips(host)
    for ip_str in resolved_ips:
        blocked, block_reason = _is_always_blocked_ip(ip_str)
        if blocked:
            return ScopeDecision(False, block_reason, target_url, resolved_ips, False)

    conn = get_connection(db_path)
    try:
        assessment = conn.execute("SELECT * FROM assessments WHERE id = ?", (assessment_id,)).fetchone()
        if assessment is None:
            return ScopeDecision(False, f"Assessment '{assessment_id}' not found", target_url, resolved_ips, False)

        if assessment["authorization_status"] not in ("Authorized", "In Progress"):
            return ScopeDecision(
                False,
                f"Assessment authorization_status is '{assessment['authorization_status']}'; must be 'Authorized' or 'In Progress'",
                target_url,
                resolved_ips,
                False,
            )

        try:
            exp_dt = datetime.fromisoformat(assessment["expires_at"].replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) > exp_dt:
                return ScopeDecision(False, "Assessment scope authorization has expired", target_url, resolved_ips, False)
        except ValueError:
            return ScopeDecision(False, "Invalid assessment expiration timestamp", target_url, resolved_ips, False)

        rules = conn.execute("SELECT * FROM scope_rules WHERE assessment_id = ?", (assessment_id,)).fetchall()
        if not rules:
            return ScopeDecision(False, "No scope rules defined for assessment", target_url, resolved_ips, False)

        parsed = urlparse(target_url.strip())
        port_part = f":{port}" if port is not None else ""
        host_fmt = f"[{host}]" if ":" in host else host
        query_part = f"?{parsed.query}" if parsed.query else ""
        normalized_target = f"{parsed.scheme.lower()}://{host_fmt}{port_part}{parsed.path or '/'}{query_part}"

        # Check exclusions first
        for rule in rules:
            if rule["rule_type"] == "exclude":
                pat = rule["pattern"].strip()
                if (
                    _url_rule_matches(parsed, host, pat)
                    or _domain_matches(host, pat)
                    or any(_ip_matches_rule(ip, pat) for ip in resolved_ips)
                ):
                    return ScopeDecision(False, f"Target matches exclusion rule '{rule['pattern']}'", normalized_target, resolved_ips, False)

        # Check allowlists
        matched_rule = None
        for rule in rules:
            rtype = rule["rule_type"]
            pat = rule["pattern"].strip()
            if rtype == "exclude":
                continue
            if rtype == "url" and _url_rule_matches(parsed, host, pat):
                matched_rule = rule
                break
            if rtype == "domain" and _domain_matches(host, pat):
                matched_rule = rule
                break
            if rtype == "ip_cidr":
                if _ip_matches_rule(host, pat):
                    matched_rule = rule
                    break

        if matched_rule is None:
            return ScopeDecision(False, "Target is outside the authorized allowlist for this assessment", normalized_target, resolved_ips, False)

        if scan_mode == "active" and not bool(matched_rule["allow_active"]):
            return ScopeDecision(False, "Active scanning is not approved for this scope rule", normalized_target, resolved_ips, False)

        is_private_or_loopback = host in ("localhost", "127.0.0.1", "::1") or any(
            _unwrap_ip(ip).is_private or _unwrap_ip(ip).is_loopback
            for ip in resolved_ips
        )
        if is_private_or_loopback:
            if not _rule_explicitly_targets_private_or_loopback(matched_rule["rule_type"], matched_rule["pattern"], resolved_ips):
                return ScopeDecision(
                    False,
                    "SSRF protection blocked private/loopback resolution not explicitly authorized by matching scope rule",
                    normalized_target,
                    resolved_ips,
                    False,
                )

        return ScopeDecision(True, "Target authorized within scope", normalized_target, resolved_ips, is_private_or_loopback)
    finally:
        conn.close()
