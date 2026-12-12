# AuditPro v1.1 — SSRF Prevention & Authorization Scope Audit

- **Primary Files Audited:** `auditpro/core/scope.py`, `auditpro/scanners/zap.py`, `server.ts`, `tests/unit/test_scope_ssrf.py`

---

## 1. Confirmed Bypass Vectors Remediated (V11-04)

| Bypass Vector | Baseline Behavior (`v1.0`) | Hardened Behavior (`v1.1`) |
|---|---|---|
| **URL Prefix Domain Confusion** (`http://example.com.attacker.com` vs `http://example.com`) | `normalized_target.startswith(pat.lower())` matched unintentionally | `_url_rule_matches()` compares exact scheme, port, exact netloc/hostname (`target_host == pat_host`), and path-segment boundaries (`/api` matches `/api/v1`, not `/apiv1`). |
| **Mixed Hex / Octal IPv4 Obfuscation** (`http://0x7f.0.0.1`, `http://127.0.0.01`, `http://2130706433`) | Used `all(...)` across octets, letting mixed forms pass; decimal integer hosts were rejected | Changed check to `any(...)` rejecting any leading-zero octal (`0177`), hex (`0x7f`), or single-integer IPv4 hostnames before resolution. |
| **IPv4-Mapped IPv6 Addresses** (`http://[::ffff:127.0.0.1]/`, `http://[::ffff:169.254.169.254]/`) | Not unwrapped or explicitly blocked on host parse | `_is_non_routable_ip()` unwraps `ip_obj.ipv4_mapped`; `validate_target_in_scope()` explicitly rejects IPv4-mapped IPv6 literals and trailing-dot/zone-ID/`0.0.0.0`/`::`/CGNAT `100.64.0.0/10` addresses unless explicitly opted in for local lab. |
| **DNS Rebinding via `ip_cidr` Rule** (`rebind.example.org` resolving to `127.0.0.1` matching `127.0.0.0/8`) | `ip_cidr` rules evaluated resolved IPs of arbitrary FQDNs | `ip_cidr` rules match only when the target host itself is a literal IP address inside the CIDR range; FQDNs resolving to non-routable/loopback IPs without explicit localhost opt-in are blocked. |
| **DAST Transport & Redirect SSRF** (`zap.py`) | `urllib.request.build_opener(_NoRedirectHandler())` respected `HTTP_PROXY`/`HTTPS_PROXY` env vars, re-resolved DNS on connect (TOCTOU), and had unbounded `read()` | Replaced with `_pinned_http_get()` connecting directly via `http.client.HTTPConnection` / `HTTPSConnection` to the validated IP returned by `validate_target_in_scope()` with explicit `Host` / SNI `server_hostname`, disabling proxies, disabling redirects (`301`/`302`/`303`/`307`/`308` returned unfollowed), and capping reads at `MAX_RESPONSE_BYTES = 1 MiB`. |

---

## 2. Fail-Closed Authorization Lifecycle

`validate_target_in_scope()` rejects execution if:
1. Assessment record does not exist.
2. `authorization_status` is not `Authorized` or `In Progress`.
3. `expires_at` timestamp is missing, invalid, or expired (`now >= expires_at`).
4. `active=True` is requested without at least one matching `scope_rules` entry with `allow_active = 1`.
5. Scheme is outside `{"http", "https"}`, userinfo (`user:pass@host`) is embedded in URL, or DNS resolution yields zero public/allowlisted IPs.

All 5 adversarial test cases in `tests/unit/test_scope_ssrf.py` pass (`python3 -m unittest`).
