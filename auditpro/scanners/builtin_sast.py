"""Built-in Python AST static security analyzer (stdlib-only fallback & companion)."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

from auditpro.core.finding import ingest_finding
from auditpro.scanners.base import ScannerRunResult, record_scan_job, sanitize_artifact_segment, write_raw_artifact

SKIP_DIRS = {"node_modules", ".git", "__pycache__", "dist", "build", ".venv", "venv"}
SECRET_VAR_RE = re.compile(r"(PASSWORD|SECRET|API_KEY|TOKEN|PRIVATE_KEY)", re.IGNORECASE)
MAX_PY_FILE_BYTES = 1024 * 1024  # 1 MiB per Python file
MAX_SCANNED_FILES = 2000


def _scan_python_file(file_path: Path, root: Path) -> list[dict]:
    findings: list[dict] = []
    if file_path.is_symlink():
        return findings
    try:
        if file_path.stat().st_size > MAX_PY_FILE_BYTES:
            return findings
        rel = str(file_path.relative_to(root))
        source = file_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=rel)
    except (OSError, SyntaxError, ValueError):
        return findings

    lines = source.splitlines()

    def snippet(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1].strip()
        return ""

    for node in ast.walk(tree):
        # Hardcoded credentials in assignments
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and SECRET_VAR_RE.search(target.id):
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str) and len(node.value.value) >= 4:
                        findings.append({
                            "title": f"Hardcoded credential in variable '{target.id}'",
                            "cwe_id": "CWE-798",
                            "category": "Hardcoded Secrets",
                            "location": f"{rel}:{node.lineno}",
                            "evidence": snippet(node.lineno),
                            "description": f"String literal assigned directly to sensitive variable '{target.id}'.",
                            "impact": "Exposed credentials in source code allow attackers to forge sessions or access protected services.",
                            "remediation": "Load secrets from environment variables (os.environ.get) or a dedicated secret manager.",
                            "confidence": "High",
                        })

        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Attribute):
                if isinstance(node.func.value, ast.Name):
                    func_name = f"{node.func.value.id}.{node.func.attr}"
                else:
                    func_name = node.func.attr
            elif isinstance(node.func, ast.Name):
                func_name = node.func.id

            # Weak hash MD5/SHA1
            if func_name in ("hashlib.md5", "hashlib.sha1"):
                findings.append({
                    "title": f"Weak cryptographic hash function ({func_name})",
                    "cwe_id": "CWE-327",
                    "category": "Cryptographic Failures",
                    "location": f"{rel}:{node.lineno}",
                    "evidence": snippet(node.lineno),
                    "description": f"Use of {func_name} is unsuitable for password hashing or integrity protection.",
                    "impact": "Unsalted or broken hash digests can be cracked rapidly using precomputed tables or GPUs.",
                    "remediation": "Use salted PBKDF2-HMAC-SHA256, scrypt, or Argon2 for password hashing.",
                    "confidence": "High",
                })

            # Pickle deserialization
            if func_name in ("pickle.loads", "pickle.load"):
                findings.append({
                    "title": "Insecure deserialization via pickle",
                    "cwe_id": "CWE-502",
                    "category": "Insecure Deserialization",
                    "location": f"{rel}:{node.lineno}",
                    "evidence": snippet(node.lineno),
                    "description": f"Calling {func_name} on untrusted input can execute arbitrary Python code.",
                    "impact": "Remote code execution (RCE) if an attacker controls the serialized payload.",
                    "remediation": "Replace pickle with JSON and signed server-side session cookies.",
                    "confidence": "High",
                })

            # Command injection: os.popen or subprocess with shell=True
            if func_name == "os.popen":
                findings.append({
                    "title": "OS command execution via os.popen (shell invocation)",
                    "cwe_id": "CWE-78",
                    "category": "Command Injection",
                    "location": f"{rel}:{node.lineno}",
                    "evidence": snippet(node.lineno),
                    "description": "os.popen invokes a system shell, allowing command injection if input is interpolated.",
                    "impact": "Arbitrary operating system command execution on the host.",
                    "remediation": "Validate inputs against a strict allowlist and use subprocess.run with an argument list (shell=False).",
                    "confidence": "High",
                })

            if func_name.startswith("subprocess.") and any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            ):
                findings.append({
                    "title": f"Subprocess invoked with shell=True ({func_name})",
                    "cwe_id": "CWE-78",
                    "category": "Command Injection",
                    "location": f"{rel}:{node.lineno}",
                    "evidence": snippet(node.lineno),
                    "description": "Invoking subprocess with shell=True exposes arguments to shell metacharacter interpretation.",
                    "impact": "Command injection if any part of the command contains untrusted data.",
                    "remediation": "Pass an explicit argument list with shell=False.",
                    "confidence": "High",
                })

            # SQL Injection: execute() with JoinedStr (f-string) or BinOp
            if func_name.endswith(".execute") or func_name == "execute":
                if node.args and isinstance(node.args[0], (ast.JoinedStr, ast.BinOp)):
                    findings.append({
                        "title": "Potential SQL injection via formatted query string",
                        "cwe_id": "CWE-89",
                        "category": "SQL Injection",
                        "location": f"{rel}:{node.lineno}",
                        "evidence": snippet(node.lineno),
                        "description": "SQL query constructed using string interpolation or concatenation inside execute().",
                        "impact": "Authentication bypass, unauthorized data exfiltration, or database tampering.",
                        "remediation": "Use parameterized SQL placeholders (?, %s) with bound tuple arguments.",
                        "confidence": "High",
                    })

            # Template XSS: render_template_string with f-string
            if func_name == "render_template_string" and node.args and isinstance(node.args[0], (ast.JoinedStr, ast.BinOp)):
                findings.append({
                    "title": "Potential XSS / SSTI in render_template_string",
                    "cwe_id": "CWE-79",
                    "category": "Cross-Site Scripting",
                    "location": f"{rel}:{node.lineno}",
                    "evidence": snippet(node.lineno),
                    "description": "User input interpolated directly into template string before rendering.",
                    "impact": "Reflected XSS or Server-Side Template Injection in client browser/server.",
                    "remediation": "Pass variables as template context parameters or use autoescaping file templates.",
                    "confidence": "High",
                })

            # Flask debug=True
            if func_name.endswith(".run") and any(
                kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            ):
                findings.append({
                    "title": "Debug mode enabled in web server",
                    "cwe_id": "CWE-94",
                    "category": "Security Misconfiguration",
                    "location": f"{rel}:{node.lineno}",
                    "evidence": snippet(node.lineno),
                    "description": "Running Flask with debug=True enables interactive debugger evaluation.",
                    "impact": "Remote code execution if debugger is reachable.",
                    "remediation": "Set debug=False and bind to 127.0.0.1 in non-local environments.",
                    "confidence": "High",
                })

    return findings


def run_builtin_sast(
    target_path: str,
    assessment_id: str,
    evidence_dir: str | None = None,
    db_path: str | None = None,
) -> ScannerRunResult:
    root = Path(target_path).resolve()
    if not root.exists():
        record_scan_job(
            assessment_id=assessment_id,
            scanner="AuditPro-AST-SAST",
            scanner_version="1.1.0",
            scan_mode="sast",
            target=target_path,
            status="failed",
            error_message=f"Target path does not exist: {target_path}",
            db_path=db_path,
        )
        return ScannerRunResult(
            scanner="AuditPro-AST-SAST",
            version="1.1.0",
            status="failed",
            error_message=f"Target path does not exist: {target_path}",
        )

    raw_findings: list[dict] = []
    files_scanned = 0
    if root.is_file():
        if root.suffix == ".py" and not root.is_symlink():
            files_scanned = 1
            raw_findings.extend(_scan_python_file(root, root.parent))
    else:
        for path in root.rglob("*.py"):
            if files_scanned >= MAX_SCANNED_FILES:
                break
            if path.is_symlink() or any(part in SKIP_DIRS for part in path.parts):
                continue
            files_scanned += 1
            raw_findings.extend(_scan_python_file(path, root))

    raw_path = ""
    if evidence_dir:
        raw_path = write_raw_artifact(
            evidence_dir,
            f"builtin_sast_{sanitize_artifact_segment(assessment_id)}.json",
            json.dumps({"files_scanned": files_scanned, "results": raw_findings}, indent=2),
        )

    status = "completed_with_findings" if raw_findings else "completed_clean"
    job_id = record_scan_job(
        assessment_id=assessment_id,
        scanner="AuditPro-AST-SAST",
        scanner_version="1.1.0",
        scan_mode="sast",
        target=str(root),
        status=status,
        findings_count=len(raw_findings),
        summary={"files_scanned": files_scanned},
        raw_output_path=raw_path,
        db_path=db_path,
    )

    finding_ids: list[str] = []
    for item in raw_findings:
        fid, _ = ingest_finding(
            assessment_id=assessment_id,
            scan_job_id=job_id,
            title=item["title"],
            category=item["category"],
            description=item["description"],
            cwe_id=item["cwe_id"],
            affected_location=item["location"],
            evidence_summary=item["evidence"],
            impact=item["impact"],
            remediation=item["remediation"],
            discovery_source="AuditPro-AST-SAST",
            confidence=item["confidence"],
            validation_status="Needs Review",
            db_path=db_path,
        )
        finding_ids.append(fid)

    return ScannerRunResult(
        scanner="AuditPro-AST-SAST",
        version="1.1.0",
        status=status,
        findings_count=len(finding_ids),
        finding_ids=finding_ids,
        raw_output_path=raw_path,
        summary={"files_scanned": files_scanned},
    )
