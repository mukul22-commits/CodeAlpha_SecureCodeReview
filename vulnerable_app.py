"""
vulnerable_app.py - DELIBERATELY INSECURE Flask app for security review.
Contains 8 vulnerabilities (see SECURITY_REVIEW.md). DO NOT deploy.
Run: pip install flask   then: python vulnerable_app.py
"""
import hashlib, os, pickle, base64, subprocess
from flask import Flask, request, render_template_string, redirect, make_response
import sqlite3

app = Flask(__name__)

DB_PASSWORD = "admin123"                      # VULN 3: CWE-798 hardcoded credential
SECRET_KEY = "supersecretkey"                 # VULN: weak hardcoded secret

LAYOUT = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title }} · Vulnerable Bank</title>
<link rel="stylesheet" href="/static/style.css">
</head>
<body>
<div class="vuln-bar">&#9888; DELIBERATELY VULNERABLE BASELINE &mdash; do not deploy. See <code>SECURITY_REVIEW.md</code>.</div>
<nav class="nav">
  <div class="nav-inner">
    <a class="brand warn" href="/">&#9888; Vulnerable <span>Bank</span></a>
    <div class="nav-links">
      <a href="/login">Login</a>
      <a href="/search">Search</a>
      <a href="/download">Download</a>
      <a href="/ping">Ping</a>
      <a href="/debug" class="btn btn-danger">Debug</a>
    </div>
  </div>
</nav>
<main class="container">
{{ body | safe }}
</main>
<footer class="footer">Baseline for the CodeAlpha secure code review &mdash; intentionally insecure.</footer>
</body>
</html>"""

def _page(title, body):
    return render_template_string(LAYOUT, title=title, body=body)

def get_db():
    conn = sqlite3.connect("app.db")
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)")
    conn.commit()
    return conn

def md5_hash(password):                       # VULN 4: CWE-327 weak hashing
    return hashlib.md5(password.encode()).hexdigest()

@app.route("/")
def home():
    return _page("Home", """
    <section class="hero">
      <span class="eyebrow">Baseline &mdash; before hardening</span>
      <h1>Vulnerable Bank</h1>
      <p class="lead">This is the deliberately insecure baseline used for the
        secure code review. It contains SQL injection, XSS, weak hashing,
        pickle deserialization, path traversal and command injection.</p>
      <div class="hero-actions">
        <a class="btn" href="/login">Login</a>
        <a class="btn btn-ghost" href="/search">Search</a>
      </div>
    </section>
    <section class="card-grid">
      <article class="card"><div class="card-icon">&#128273;</div><h3>Login</h3><p>SQL injection via f-string query; MD5 password hash.</p><a class="btn" href="/login">Open Login</a></article>
      <article class="card"><div class="card-icon">&#128269;</div><h3>Search</h3><p>Second SQL injection and reflected XSS in results.</p><a class="btn" href="/search?q=test">Try Search</a></article>
      <article class="card"><div class="card-icon">&#128230;</div><h3>Download</h3><p>Path traversal lets you read any file on disk.</p><a class="btn" href="/download">Open Download</a></article>
      <article class="card"><div class="card-icon">&#127760;</div><h3>Ping</h3><p>OS command injection through os.popen.</p><a class="btn" href="/ping">Open Ping</a></article>
    </section>
    <section class="panel">
      <h2>Known weaknesses in this file</h2>
      <ul class="check-list">
        <li>&#10060; SQL injection &mdash; login, search, register</li>
        <li>&#10060; Reflected XSS &mdash; raw HTML output</li>
        <li>&#10060; Unsalted MD5 password hashing</li>
        <li>&#10060; Pickle deserialization from a cookie</li>
        <li>&#10060; Path traversal in /download</li>
        <li>&#10060; Command injection in /ping</li>
        <li>&#10060; Hardcoded secrets and debug mode exposed</li>
      </ul>
    </section>
    """)

@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        user = request.form["username"]
        pwd = md5_hash(request.form["password"])
        # VULN 1: CWE-89 SQL injection (f-string query)
        query = f"SELECT * FROM users WHERE username='{user}' AND password='{pwd}'"
        conn = get_db()
        row = conn.execute(query).fetchone()
        if row:
            # VULN 5: CWE-502 insecure deserialization (pickle in cookie)
            data = base64.b64encode(pickle.dumps({"user": row[1], "admin": True})).decode()
            resp = make_response(redirect("/dashboard"))
            resp.set_cookie("session", data)
            return resp
        error = "Invalid credentials"
    return _page("Login", f"""
    <div class="auth-wrap">
      <div class="auth-card">
        <span class="eyebrow">Vulnerable baseline</span>
        <h2>Sign in</h2>
        <p class="muted">Credentials are checked with a SQL injection-prone query and MD5.</p>
        <div class="alert alert-error">{error}</div>
        <form method="post" class="form">
          <label>Username<input type="text" name="username" placeholder="alice" required autofocus></label>
          <label>Password<input type="password" name="password" placeholder="&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;" required></label>
          <button type="submit" class="btn btn-block">Sign in</button>
        </form>
      </div>
    </div>
    """)

@app.route("/dashboard")
def dashboard():
    # VULN 5 continued: untrusted pickle.loads
    cookie = request.cookies.get("session", "")
    try:
        data = pickle.loads(base64.b64decode(cookie))
        return _page("Dashboard", f"""
        <section class="panel">
          <span class="eyebrow">Authenticated (baseline)</span>
          <h1>Welcome {data['user']}</h1>
          <p class="muted">admin = {data['admin']}</p>
          <a class="btn" href="/">Return Home</a>
        </section>
        """)
    except Exception:
        return _page("Dashboard", """
        <section class="panel">
          <h1>Invalid session</h1>
          <p class="muted">The pickle cookie could not be decoded.</p>
          <a class="btn" href="/login">Login</a>
        </section>
        """)

@app.route("/search")
def search():
    q = request.args.get("q", "")
    conn = get_db()
    # VULN 1b: second SQLi
    rows = conn.execute(f"SELECT username FROM users WHERE username LIKE '%{q}%'").fetchall()
    # VULN 2: CWE-79 reflected XSS - raw HTML render
    html = "<h2>Search results</h2>" + "".join(f"<p>User: {r[0]}</p>" for r in rows)
    return _page("Search", f"""
    <section class="panel">
      <span class="eyebrow">Vulnerable baseline</span>
      <h1>Search</h1>
      <form method="get" class="form-row">
        <input type="text" name="q" value="{q}" placeholder="Search users…" autofocus>
        <button type="submit" class="btn">Search</button>
      </form>
      <p class="muted">You searched: {q}</p>
      {html}
    </section>
    """)

@app.route("/download")
def download():
    # VULN 6: CWE-22 path traversal
    path = request.args.get("file", "readme.txt")
    try:
        with open(path, "r") as f:
            content = f.read()
        return _page("Download", f"""
        <section class="panel">
          <span class="eyebrow">Vulnerable baseline</span>
          <h1>Download</h1>
          <form method="get" class="form-row">
            <input type="text" name="file" value="{path}" placeholder="readme.txt" autofocus>
            <button type="submit" class="btn">Download</button>
          </form>
          <pre class="preview">{content}</pre>
        </section>
        """)
    except Exception as e:
        # VULN 12: CWE-209 error message disclosure (leaks filesystem paths)
        return _page("Download", f"""
        <section class="panel">
          <span class="eyebrow">Vulnerable baseline</span>
          <h1>Download</h1>
          <form method="get" class="form-row">
            <input type="text" name="file" value="{path}" placeholder="readme.txt" autofocus>
            <button type="submit" class="btn">Download</button>
          </form>
          <div class="alert alert-error">Error: {e}</div>
        </section>
        """)

@app.route("/ping", methods=["GET", "POST"])
def ping():
    host = request.form.get("host", request.args.get("host", "8.8.8.8"))
    # VULN 7: CWE-78 OS command injection
    result = os.popen(f"ping -n 1 {host}").read()
    return _page("Ping", f"""
    <section class="panel">
      <span class="eyebrow">Vulnerable baseline</span>
      <h1>Ping</h1>
      <form method="get" class="form-row">
        <input type="text" name="host" value="{host}" placeholder="8.8.8.8" autofocus>
        <button type="submit" class="btn">Ping</button>
      </form>
      <pre class="preview">{result}</pre>
    </section>
    """)

@app.route("/register", methods=["POST"])
def register():
    user = request.form["username"]
    pwd = md5_hash(request.form["password"])
    conn = get_db()
    # VULN 8: CWE-89 in INSERT + stores MD5
    conn.execute(f"INSERT INTO users (username, password) VALUES ('{user}', '{pwd}')")
    conn.commit()
    return "Registered!"

@app.route("/debug")
def debug_info():
    # VULN: information disclosure
    return subprocess.check_output("systeminfo", shell=True).decode(errors="ignore")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)   # VULN: debug mode exposed
