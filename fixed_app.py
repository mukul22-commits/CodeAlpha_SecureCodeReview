"""
fixed_app.py - hardened version. All 8 findings remediated.
Run: python fixed_app.py
"""
import hashlib, os, hmac, secrets, subprocess
from flask import Flask, request, render_template_string, redirect, make_response, session
from markupsafe import escape
import sqlite3

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET_KEY", secrets.token_hex(32))  # FIX 3/4

DB_PATH = os.environ.get("DB_PATH", "app_secure.db")

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""CREATE TABLE IF NOT EXISTS users
                    (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT)""")
    conn.commit()
    return conn

def hash_password(password: str, salt: bytes = None) -> str:
    # FIX 4: PBKDF2 (CWE-327) - slow, salted, keyed
    salt = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000)
    return salt.hex() + ":" + dk.hex()

def verify_password(password: str, stored: str) -> bool:
    salt_hex, dk_hex = stored.split(":")
    return hmac.compare_digest(hash_password(password, bytes.fromhex(salt_hex)), stored)

@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        user = request.form["username"]
        conn = get_db()
        # FIX 1: parameterized query (CWE-89)
        row = conn.execute("SELECT * FROM users WHERE username = ?", (user,)).fetchone()
        if row and verify_password(request.form["password"], row[2]):
            session["user"] = row[1]                      # FIX 5: signed session, no pickle
            session["admin"] = False
            return redirect("/dashboard")
        error = "Invalid credentials"
    return render_template_string("""
        <form method=post>
          <input name=username required>
          <input name=password type=password required>
          <button>Login</button>
        </form>
        <p style=color:red>{{ error }}</p>
    """, error=error)

@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect("/login")
    return f"Welcome {escape(session['user'])} (admin={session['admin']})"  # FIX 2: escaping

@app.route("/search")
def search():
    q = request.args.get("q", "")
    conn = get_db()
    rows = conn.execute("SELECT username FROM users WHERE username LIKE ?",
                        (f"%{q}%",)).fetchall()           # FIX 1
    safe = "".join(f"<p>User: {escape(r[0])}</p>" for r in rows)  # FIX 2: CWE-79
    return f"<p>You searched: {escape(q)}</p>" + safe

@app.route("/download")
def download():
    # FIX 6: path traversal (CWE-22) - resolve + prefix check
    base = os.path.abspath("files")
    path = os.path.abspath(os.path.join(base, request.args.get("file", "readme.txt")))
    if not path.startswith(base):
        return "Forbidden", 403
    with open(path, "r") as f:
        return f"<pre>{escape(f.read())}</pre>"

@app.route("/ping", methods=["GET", "POST"])
def ping():
    host = (request.form.get("host") or request.args.get("host") or "8.8.8.8").strip()
    import re
    if not re.fullmatch(r"[\w.-]+", host) or host.startswith((";", "|", "&", "$")):  # FIX 7
        return "Invalid host", 400
    result = subprocess.run(["ping", "-n", "1", host], capture_output=True, text=True)
    return f"<pre>{escape(result.stdout)}</pre>"          # no shell=True

@app.route("/register", methods=["POST"])
def register():
    user = request.form["username"]
    conn = get_db()
    try:                                                  # FIX 1+8: param + unique constraint
        conn.execute("INSERT INTO users (username, password) VALUES (?, ?)",
                     (user, hash_password(request.form["password"])))
        conn.commit()
    except sqlite3.IntegrityError:
        return "User exists", 409
    return "Registered!"

@app.after_request
def secure_headers(resp):                                 # FIX: security headers
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Content-Security-Policy"] = "default-src 'self'"
    return resp

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)     # FIX: localhost only, no debug