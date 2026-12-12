"""
lab/fixed_app.py - Hardened Educational Reference Implementation
Demonstrates remediations for SQLi, XSS, weak hashing, pickle, path traversal, and CMDi.
"""
import hashlib
import hmac
import os
import re
import secrets
import shutil
import sqlite3
import subprocess  # nosec B404 - argument list only, allowlisted host
from flask import Flask, abort, escape, redirect, render_template_string, request, session

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")
PING_EXE = shutil.which("ping")


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100000)
    return f"{salt.hex()}:{digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, _ = stored.split(":", 1)
        salt = bytes.fromhex(salt_hex)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(hash_password(password, salt), stored)


def valid_host(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        return all(0 <= int(o) <= 255 for o in host.split("."))
    return bool(re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*", host))


@app.route("/search")
def search():
    q = (request.args.get("q") or "")[:200]
    conn = sqlite3.connect("lab_fixed.db")
    rows = conn.execute("SELECT username FROM users WHERE username LIKE ?", (f"%{q}%",)).fetchall()
    safe_q = escape(q)
    return render_template_string("<h1>Results for {{ q }}</h1><p>{{ rows }}</p>", q=safe_q, rows=rows)


@app.route("/download")
def download():
    base = os.path.abspath("files")
    filename = request.args.get("file", "readme.txt")
    target = os.path.abspath(os.path.join(base, filename))
    if os.path.commonpath([base, target]) != base:
        abort(403)
    if not os.path.isfile(target):
        abort(404)
    with open(target, "r", encoding="utf-8") as f:
        return escape(f.read())


@app.route("/ping")
def ping():
    host = (request.args.get("host") or "127.0.0.1").strip()
    if not valid_host(host) or PING_EXE is None:
        abort(400)
    res = subprocess.run([PING_EXE, "-c", "1", host], capture_output=True, text=True, timeout=5)  # nosec B603
    return escape(res.stdout)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5002, debug=False)
