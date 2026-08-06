"""
fixed_app.py - Hardened Secure Version
CodeAlpha Secure Coding Review

Author: Mukul Sharma
"""

import hashlib
import hmac
import os
import secrets
import sqlite3
import subprocess
import re

from flask import (
    Flask,
    request,
    render_template_string,
    redirect,
    session,
)

from markupsafe import escape

app = Flask(__name__)

app.secret_key = os.environ.get(
    "APP_SECRET_KEY",
    secrets.token_hex(32)
)

DB_PATH = os.environ.get(
    "DB_PATH",
    "app_secure.db"
)


############################################################
# DATABASE
############################################################

def get_db():
    conn = sqlite3.connect(DB_PATH)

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

    return conn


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
    salt_hex, digest = stored.split(":")

    return hmac.compare_digest(
        hash_password(password, bytes.fromhex(salt_hex)),
        stored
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
def login():
    error = ""

    if request.method == "POST":
        username = request.form["username"]

        conn = get_db()

        row = conn.execute(
            "SELECT * FROM users WHERE username=?",
            (username,)
        ).fetchone()

        if row and verify_password(
            request.form["password"],
            row[2]
        ):
            session["user"] = row[1]
            session["admin"] = False

            return redirect("/dashboard")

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

""", error=error)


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
    q = request.args.get("q", "")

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

    if not path.startswith(base):
        return "Forbidden", 403

    with open(path, "r") as f:
        return "<pre>" + escape(f.read()) + "</pre>"


############################################################
# PING
############################################################

@app.route("/ping", methods=["GET", "POST"])
def ping():
    host = (
        request.form.get("host")
        or request.args.get("host")
        or "8.8.8.8"
    ).strip()

    if not re.fullmatch(r"[\w.-]+", host) or host.startswith((";", "|", "&", "$")):
        return "Invalid host", 400

    result = subprocess.run(
        ["ping", "-n", "1", host],
        capture_output=True,
        text=True
    )

    return "<pre>" + escape(result.stdout) + "</pre>"


############################################################
# REGISTER
############################################################

@app.route("/register", methods=["POST"])
def register():
    user = request.form["username"]

    conn = get_db()

    try:
        conn.execute(
            "INSERT INTO users(username,password) VALUES(?,?)",
            (
                user,
                hash_password(request.form["password"])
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