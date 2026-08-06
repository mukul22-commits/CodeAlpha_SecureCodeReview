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

def get_db():
    conn = sqlite3.connect("app.db")
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)")
    conn.commit()
    return conn

def md5_hash(password):                       # VULN 4: CWE-327 weak hashing
    return hashlib.md5(password.encode()).hexdigest()

@app.route("/")
def home():
    return "<h1>Vulnerable Bank</h1><a href='/login'>Login</a> | <a href='/search'>Search</a> | <a href='/download'>Download</a> | <a href='/ping'>Ping</a>"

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
    return render_template_string("""
        <form method=post>
          <input name=username placeholder=Username>
          <input name=password type=password placeholder=Password>
          <button>Login</button>
        </form>
        <p style=color:red>{{ error }}</p>
    """, error=error)

@app.route("/dashboard")
def dashboard():
    # VULN 5 continued: untrusted pickle.loads
    cookie = request.cookies.get("session", "")
    try:
        data = pickle.loads(base64.b64decode(cookie))
        return f"Welcome {data['user']} (admin={data['admin']})"
    except Exception:
        return "Invalid session"

@app.route("/search")
def search():
    q = request.args.get("q", "")
    conn = get_db()
    # VULN 1b: second SQLi
    rows = conn.execute(f"SELECT username FROM users WHERE username LIKE '%{q}%'").fetchall()
    # VULN 2: CWE-79 reflected XSS - raw HTML render
    html = "<h2>Search results</h2>" + "".join(f"<p>User: {r[0]}</p>" for r in rows)
    return f"<p>You searched: {q}</p>" + html

@app.route("/download")
def download():
    # VULN 6: CWE-22 path traversal
    path = request.args.get("file", "readme.txt")
    try:
        with open(path, "r") as f:
            return f"<pre>{f.read()}</pre>"
    except Exception as e:
        return f"Error: {e}"

@app.route("/ping", methods=["GET", "POST"])
def ping():
    host = request.form.get("host", request.args.get("host", "8.8.8.8"))
    # VULN 7: CWE-78 OS command injection
    result = os.popen(f"ping -n 1 {host}").read()
    return f"<pre>{result}</pre>"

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