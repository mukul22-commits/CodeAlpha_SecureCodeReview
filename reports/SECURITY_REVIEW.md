\# Security Code Review Report



\*\*Date:\*\* 2026-08-06  

\*\*Reviewer:\*\* Mukul  

\*\*Method:\*\* Manual inspection + Bandit static analysis (Python)  

\*\*Target:\*\* Flask web application (vulnerable\_app.py), Python 3.14



\## Executive Summary

Reviewed a Flask web application and found 8 vulnerabilities:

4 High, 3 Medium, 1 Low severity.

Top risks: SQL injection (auth bypass + data theft), reflected XSS,

insecure deserialization enabling remote code execution, and OS command

injection (full host takeover). All findings were reproduced in a local

lab and remediated in fixed\_app.py.



\## Findings



| # | Location | CWE | Severity | Description | Remediation (fixed\_app.py) |

|---|----------|-----|----------|-------------|----------------------------|

| 1 | login() | CWE-89 | High (9.8) | SQL injection: `' OR 1=1 --` bypasses auth | Parameterized queries |

| 2 | search() | CWE-79 | Medium (6.1) | Reflected XSS via `?q=<script>` | Jinja autoescape + escape() |

| 3 | DB\_PASSWORD | CWE-798 | High (8.1) | Hardcoded DB/admin credential | Environment variables |

| 4 | md5\_hash() | CWE-327 | Medium (5.9) | MD5 password hashing (crackable) | PBKDF2-HMAC-SHA256, 100k iters, salt |

| 5 | dashboard() | CWE-502 | High (9.8) | pickle.loads on user cookie -> RCE | Flask signed sessions |

| 6 | /download | CWE-22 | High (7.5) | Path traversal reads any file | abspath + prefix allowlist |

| 7 | /ping | CWE-78 | High (9.8) | os.popen command injection | Whitelist regex + subprocess list args |

| 8 | /register | CWE-89 | Low (3.7) | SQL injection in INSERT | Parameterized INSERT + UNIQUE constraint |



\## Reproduction (lab only)

\- SQLi:  POST /login   username = `' OR '1'='1`

\- XSS:   GET  /search?q=<script>alert(1)</script>

\- Traversal: GET /download?file=../../../../Windows/win.ini

\- RCE:   GET /ping?host=8.8.8.8;whoami



\## Secure coding best practices applied

1\. Never trust input - validate, whitelist, escape on output

2\. Parameterized queries for ALL database access

3\. Secrets via environment variables, never in source

4\. Use modern KDFs (PBKDF2/bcrypt/argon2), never MD5/SHA1

5\. Never deserialize untrusted data (no pickle)

6\. Run with least privilege, disable debug, bind localhost

7\. Add security headers (CSP, X-Frame-Options, nosniff)



\## Bandit results

\- vulnerable\_app.py: 4 High, 3 Medium, 1 Low (see bandit\_report\_vulnerable.html)

\- fixed\_app.py: 0 High, 0 Medium, 0 Low (see bandit\_report\_fixed.html)

