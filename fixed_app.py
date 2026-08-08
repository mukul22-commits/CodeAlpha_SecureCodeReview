"""
fixed_app.py - Hardened Secure Version
CodeAlpha Secure Coding Review

Author: Mukul Sharma
"""

import hashlib
import hmac
import os
import re
import secrets
import shutil
import sqlite3
# subprocess is required for /ping; all arguments are allowlisted before use.
import subprocess  # nosec B404
import time
import warnings
from datetime import timedelta
from functools import wraps

from flask import (
    Flask,
    abort,
    g,
    request,
    render_template_string,
    redirect,
    session,
)

from markupsafe import escape

app = Flask(__name__)

APP_ENV = os.environ.get("APP_ENV", "development")

SECRET_KEY = os.environ.get("APP_SECRET_KEY")
if not SECRET_KEY:
    if APP_ENV == "production":
        raise RuntimeError(
            "APP_SECRET_KEY must be set via the environment in production."
        )
    SECRET_KEY = secrets.token_hex(32)
    warnings.warn(
        "APP_SECRET_KEY is not set; using a random development-only key. "
        "Sessions will be invalidated on every restart."
    )

app.secret_key = SECRET_KEY

DB_PATH = os.environ.get(
    "DB_PATH",
    "app_secure.db"
)

# Session security: signed Flask session cookie
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"
)
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)

# Login rate limiting (in-memory; educational demo only)
RATE_LIMIT_MAX_ATTEMPTS = int(os.environ.get("RATE_LIMIT_MAX_ATTEMPTS", "5"))
RATE_LIMIT_WINDOW_SECONDS = int(os.environ.get("RATE_LIMIT_WINDOW_SECONDS", "300"))
_login_attempts = {}

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")


############################################################
# DATABASE
############################################################

def get_db():
    conn = getattr(g, "_db", None)

    if conn is None:
        conn = sqlite3.connect(DB_PATH, timeout=5)

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users(
                id INTEGER PRIMARY KEY,
                username TEXT UNIQUE,
                password TEXT
            )
            """
        )

        conn.commit()
        g._db = conn

    return conn


@app.teardown_appcontext
def close_db(exc):
    conn = g.pop("_db", None)

    if conn is not None:
        conn.close()


############################################################
# PASSWORDS
############################################################

def hash_password(password: str, salt=None):
    salt = salt or os.urandom(16)

    key = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt,
        100000
    )

    return salt.hex() + ":" + key.hex()


def verify_password(password, stored):
    try:
        salt_hex, _digest = stored.split(":", 1)
        salt = bytes.fromhex(salt_hex)
    except (AttributeError, TypeError, ValueError):
        return False

    return hmac.compare_digest(
        hash_password(password, salt),
        stored
    )


def is_valid_password(password):
    return isinstance(password, str) and 8 <= len(password) <= 128


def get_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


def csrf_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if request.method == "POST":
            token = request.form.get("csrf_token")
            if not token or not hmac.compare_digest(
                token, get_csrf_token()
            ):
                abort(400, description="CSRF token missing or invalid")
        return view(*args, **kwargs)

    return wrapper


def _client_ip():
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def _is_login_rate_limited():
    now = time.time()
    attempts = [
        t for t in _login_attempts.get(_client_ip(), [])
        if now - t < RATE_LIMIT_WINDOW_SECONDS
    ]
    return len(attempts) >= RATE_LIMIT_MAX_ATTEMPTS


def _record_login_attempt():
    key = _client_ip()
    now = time.time()
    attempts = [
        t for t in _login_attempts.get(key, [])
        if now - t < RATE_LIMIT_WINDOW_SECONDS
    ]
    attempts.append(now)
    _login_attempts[key] = attempts


def _clear_login_attempts():
    _login_attempts.pop(_client_ip(), None)


def _valid_host(host):
    """Strict allowlist for ping targets: IPv4 addresses or DNS hostnames.

    Each label must start and end with an alphanumeric character and contain
    only letters, digits, or hyphens. Consecutive dots, shell metacharacters
    and empty labels are rejected.
    """
    if not isinstance(host, str) or not (1 <= len(host) <= 253):
        return False

    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        return all(0 <= int(octet) <= 255 for octet in host.split("."))

    return bool(
        re.fullmatch(
            r"[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?"
            r"(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*",
            host,
        )
    )


############################################################
# HOME PAGE
############################################################

@app.route("/")
def home():
    return render_template_string("""

<!DOCTYPE html>

<html>

<head>

<title>CodeAlpha Secure Coding Review</title>

<style>

body{

margin:0;

font-family:Arial,Helvetica,sans-serif;

background:#0f172a;

color:white;

}

.wrapper{

width:85%;

margin:50px auto;

}

.header{

background:#1e293b;

padding:35px;

border-radius:15px;

box-shadow:0 0 15px rgba(0,0,0,.35);

text-align:center;

}

.header h1{

margin:0;

color:#38bdf8;

}

.cards{

display:flex;

justify-content:center;

gap:25px;

margin-top:35px;

flex-wrap:wrap;

}

.card{

width:240px;

background:#1e293b;

padding:25px;

border-radius:15px;

text-align:center;

box-shadow:0 0 12px rgba(0,0,0,.3);

}

.card h3{

color:#38bdf8;

}

.btn{

display:inline-block;

margin-top:15px;

padding:12px 22px;

background:#0ea5e9;

border-radius:6px;

text-decoration:none;

color:white;

font-weight:bold;

}

.footer{

margin-top:35px;

text-align:center;

color:#94a3b8;

}

</style>

</head>

<body>

<div class="wrapper">

<div class="header">

<h1>🔒 Secure Flask Application</h1>

<p>

CodeAlpha Secure Coding Review

</p>

<p>

This application demonstrates secure coding practices
after remediating multiple security vulnerabilities.

</p>

</div>

<div class="cards">

<div class="card">

<h3>🔑 Login</h3>

<p>

Secure authentication with PBKDF2 password hashing.

</p>

<a href="/login" class="btn">

Open

</a>

</div>

<div class="card">

<h3>🔍 Search</h3>

<p>

Safe parameterized SQL queries.

</p>

<a href="/search?q=test" class="btn">

Open

</a>

</div>

<div class="card">

<h3>📡 Ping</h3>

<p>

Protected command execution.

</p>

<a href="/ping" class="btn">

Open

</a>

</div>

</div>

<div class="footer">

Python • Flask • SQLite • Bandit

</div>

</div>

</body>

</html>

""")


############################################################
# LOGIN
############################################################

@app.route("/login", methods=["GET", "POST"])
@csrf_required
def login():
    error = ""

    if request.method == "POST":
        if _is_login_rate_limited():
            abort(429, description="Too many login attempts. Please try again later.")

        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""

        if not USERNAME_RE.fullmatch(username) or not password:
            _record_login_attempt()
            error = "Invalid username or password"
        else:
            conn = get_db()

            row = conn.execute(
                "SELECT * FROM users WHERE username=?",
                (username,)
            ).fetchone()

            if row and verify_password(password, row[2]):
                _clear_login_attempts()
                session["user"] = row[1]
                session["admin"] = False

                return redirect("/dashboard")

            _record_login_attempt()
            error = "Invalid username or password"

    return render_template_string("""

<!DOCTYPE html>

<html>

<head>

<title>Secure Login</title>

<style>

body{

margin:0;

padding:0;

font-family:Arial,Helvetica,sans-serif;

background:#0f172a;

}

.container{

width:400px;

margin:70px auto;

background:white;

padding:35px;

border-radius:12px;

box-shadow:0 10px 25px rgba(0,0,0,.25);

}

h2{

text-align:center;

color:#2563eb;

}

input{

width:100%;

padding:12px;

margin-top:12px;

margin-bottom:18px;

border:1px solid #ccc;

border-radius:6px;

box-sizing:border-box;

}

button{

width:100%;

padding:12px;

background:#2563eb;

color:white;

border:none;

border-radius:6px;

cursor:pointer;

font-size:16px;

}

button:hover{

background:#1d4ed8;

}

.error{

color:red;

text-align:center;

}

.home{

text-align:center;

margin-top:20px;

}

.home a{

text-decoration:none;

color:#2563eb;

}

</style>

</head>

<body>

<div class="container">

<h2>🔒 Secure Login</h2>

<form method="POST">

<input
type="text"
name="username"
placeholder="Username"
required>

<input
type="password"
name="password"
placeholder="Password"
required>

<input
type="hidden"
name="csrf_token"
value="{{ csrf_token }}">

<button type="submit">

Login

</button>

</form>

<p class="error">

{{ error }}

</p>

<div class="home">

<a href="/">⬅ Return Home</a>

</div>

</div>

</body>

</html>

""", error=error, csrf_token=get_csrf_token())


############################################################
# DASHBOARD
############################################################

@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect("/login")

    return render_template_string("""

<!DOCTYPE html>

<html>

<head>

<title>Dashboard</title>

<style>

body{

font-family:Arial;

background:#f4f7fa;

padding:40px;

}

.card{

max-width:700px;

margin:auto;

background:white;

padding:30px;

border-radius:12px;

box-shadow:0 5px 15px rgba(0,0,0,.15);

}

h1{

color:#2563eb;

}

</style>

</head>

<body>

<div class="card">

<h1>

Welcome {{ user }}

</h1>

<p>

Authentication Successful.

</p>

<p>

Admin Privileges:

<strong>{{ admin }}</strong>

</p>

<hr>

<h3>

Implemented Security Fixes

</h3>

<ul>

<li>✔ SQL Injection Prevention</li>

<li>✔ XSS Protection</li>

<li>✔ Secure Password Hashing (PBKDF2)</li>

<li>✔ Secure Sessions</li>

<li>✔ Security Headers</li>

<li>✔ Path Traversal Protection</li>

<li>✔ Command Injection Protection</li>

</ul>

<p>

<a href="/">Return Home</a>

</p>

</div>

</body>

</html>

""",

user=escape(session["user"]),

admin=session["admin"]

)


############################################################
# SEARCH
############################################################

@app.route("/search")
def search():
    q = (request.args.get("q", "") or "")[:200]

    conn = get_db()

    rows = conn.execute(
        "SELECT username FROM users WHERE username LIKE ?",
        (f"%{q}%",)
    ).fetchall()

    users = "".join(
        f"<li>{escape(r[0])}</li>"
        for r in rows
    )

    return f"""

    <h2>Search Result</h2>

    <p>

    Search:

    <strong>{escape(q)}</strong>

    </p>

    <ul>

    {users}

    </ul>

    <a href="/">Return Home</a>

    """


############################################################
# DOWNLOAD
############################################################

@app.route("/download")
def download():
    base = os.path.abspath("files")

    path = os.path.abspath(
        os.path.join(
            base,
            request.args.get("file", "readme.txt")
        )
    )

    try:
        common = os.path.commonpath([base, path])
    except ValueError:
        abort(403)

    if common != base:
        abort(403)

    if not os.path.isfile(path):
        abort(404)

    try:
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
    except OSError:
        abort(500)

    return "<pre>" + escape(content) + "</pre>"


############################################################
# PING
############################################################

PING_EXE = shutil.which("ping")

@app.route("/ping", methods=["GET", "POST"])
@csrf_required
def ping():
    host = (
        request.form.get("host")
        or request.args.get("host")
        or "8.8.8.8"
    ).strip()

    if not _valid_host(host):
        return "Invalid host", 400

    if PING_EXE is None:
        return "ping is not available on this system", 500

    # `host` was validated against a strict allowlist regex above.
    result = subprocess.run(  # nosec B603
        [PING_EXE, "-n", "1", host],
        capture_output=True,
        text=True
    )

    return "<pre>" + escape(result.stdout) + "</pre>"


############################################################
# REGISTER
############################################################

@app.route("/register", methods=["POST"])
@csrf_required
def register():
    user = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""

    if not USERNAME_RE.fullmatch(user):
        return "Invalid username: 3-32 chars, letters/digits/underscore only", 400

    if not is_valid_password(password):
        return "Invalid password: must be 8-128 characters", 400

    conn = get_db()

    try:
        conn.execute(
            "INSERT INTO users(username,password) VALUES(?,?)",
            (
                user,
                hash_password(password)
            )
        )
        conn.commit()

    except sqlite3.IntegrityError:
        return "User exists", 409

    return "Registered!"


############################################################
# SECURITY HEADERS
############################################################

@app.after_request
def secure_headers(response):
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

    if not response.headers.get("Content-Type"):
        response.headers["Content-Type"] = "text/html; charset=utf-8"

    return response


############################################################
# CUSTOM 404 PAGE
############################################################

@app.errorhandler(404)
def page_not_found(e):
    return render_template_string("""

<!DOCTYPE html>

<html>

<head>

<title>404 - Page Not Found</title>

<style>

body{

margin:0;

font-family:Arial,Helvetica,sans-serif;

background:#0f172a;

display:flex;

justify-content:center;

align-items:center;

height:100vh;

color:white;

}

.card{

background:#1e293b;

padding:40px;

border-radius:15px;

text-align:center;

box-shadow:0 10px 20px rgba(0,0,0,.3);

}

h1{

font-size:80px;

margin:0;

color:#ef4444;

}

p{

font-size:18px;

color:#cbd5e1;

}

a{

display:inline-block;

margin-top:20px;

padding:12px 25px;

background:#2563eb;

color:white;

text-decoration:none;

border-radius:8px;

font-weight:bold;

}

</style>

</head>

<body>

<div class="card">

<h1>404</h1>

<p>

The page you requested could not be found.

</p>

<a href="/">Return Home</a>

</div>

</body>

</html>

"""), 404


############################################################
# CUSTOM 500 AND 429 PAGES (no stack traces exposed)
############################################################

@app.errorhandler(500)
def internal_error(e):
    return render_template_string("""

<!DOCTYPE html>

<html>

<head>

<title>500 - Server Error</title>

<style>

body{

font-family:Arial,sans-serif;

background:#0f172a;

color:white;

display:flex;

justify-content:center;

align-items:center;

height:100vh;

}

.card{

background:#1e293b;

padding:40px;

border-radius:15px;

text-align:center;

}

a{

display:inline-block;

margin-top:20px;

padding:12px 25px;

background:#2563eb;

color:white;

text-decoration:none;

border-radius:8px;

}

</style>

</head>

<body>

<div class="card">

<h1>500</h1>

<p>An unexpected error occurred. Please try again later.</p>

<a href="/">Return Home</a>

</div>

</body>

</html>

"""), 500


@app.errorhandler(429)
def too_many_requests(e):
    return render_template_string("""

<!DOCTYPE html>

<html>

<head>

<title>429 - Too Many Requests</title>

</head>

<body style="font-family:Arial,sans-serif;background:#0f172a;color:white;display:flex;justify-content:center;align-items:center;height:100vh;">

<div style="background:#1e293b;padding:40px;border-radius:15px;text-align:center;">

<h1>429</h1>

<p>Too many requests. Please try again later.</p>

<a href="/" style="display:inline-block;margin-top:20px;padding:12px 25px;background:#2563eb;color:white;text-decoration:none;border-radius:8px;">Return Home</a>

</div>

</body>

</html>

"""), 429


############################################################
# MAIN
############################################################

if __name__ == "__main__":
    print("=" * 60)
    print("CodeAlpha Secure Coding Review")
    print("Secure Flask Application")
    print("=" * 60)
    print("Running on: http://127.0.0.1:5000")
    print("=" * 60)

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )