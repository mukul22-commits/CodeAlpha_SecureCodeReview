"""
lab/vulnerable_app.py - Intentionally Insecure Educational Baseline
Preserved for SAST/DAST comparison in an isolated localhost lab ONLY.
Never deploy or expose on non-loopback interfaces.
"""
import base64
import hashlib
import os
import pickle
import sqlite3
from flask import Flask, make_response, redirect, render_template_string, request

app = Flask(__name__)

# Intentionally weak/hardcoded credentials for educational CWE-798 detection
DB_PASSWORD = "admin123"
SECRET_KEY = "supersecretkey"
app.secret_key = SECRET_KEY


def md5_hash(password: str) -> str:
    # CWE-327: Unsalted weak MD5 hash
    return hashlib.md5(password.encode()).hexdigest()


def get_db():
    conn = sqlite3.connect("lab_vulnerable.db")
    conn.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT, password TEXT)")
    return conn


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    conn = get_db()
    # CWE-89: SQL Injection via string interpolation
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{md5_hash(password)}'"
    row = conn.execute(query).fetchone()
    if row:
        resp = make_response(redirect("/dashboard"))
        # CWE-502 & CWE-614: Untrusted pickle cookie without HttpOnly/Secure
        token = base64.b64encode(pickle.dumps({"user": row[1], "admin": False})).decode()
        resp.set_cookie("session_data", token)
        return resp
    return "Invalid credentials", 401


@app.route("/dashboard")
def dashboard():
    raw = request.cookies.get("session_data", "")
    # CWE-502: Insecure deserialization
    data = pickle.loads(base64.b64decode(raw))
    return f"Welcome {data['user']}"


@app.route("/search")
def search():
    q = request.args.get("q", "")
    conn = get_db()
    # CWE-89 + CWE-79: SQL injection and unescaped HTML output
    rows = conn.execute(f"SELECT username FROM users WHERE username LIKE '%{q}%'").fetchall()
    return render_template_string(f"<h1>Results for {q}</h1><p>{rows}</p>")


@app.route("/download")
def download():
    filename = request.args.get("file", "readme.txt")
    # CWE-22 + CWE-209: Path traversal and raw error exposure
    try:
        with open(os.path.join("files", filename), "r", encoding="utf-8") as f:
            return f.read()
    except Exception as exc:
        return f"Error: {exc}", 500


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # CWE-78: OS command injection
    return os.popen(f"ping -c 1 {host}").read()


if __name__ == "__main__":
    # Bound strictly to localhost with debug=False per AuditPro safety policy
    app.run(host="127.0.0.1", port=5001, debug=False)
