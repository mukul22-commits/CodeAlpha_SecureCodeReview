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
    has_request_context,
    request,
    redirect,
    render_template,
    session,
)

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
# TEMPLATE CONTEXT
############################################################

@app.context_processor
def inject_session_user():
    if not has_request_context():
        return {"logged_in": False, "current_user": None}
    return {
        "logged_in": "user" in session,
        "current_user": session.get("user"),
    }


############################################################
# HOME PAGE
############################################################

@app.route("/")
def home():
    return render_template("home.html")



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

    return render_template(
        "login.html",
        error=error,
        csrf_token=get_csrf_token()
    )



############################################################
# DASHBOARD
############################################################

@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect("/login")

    return render_template(
        "dashboard.html",
        user=session.get("user"),
        admin=session.get("admin"),
        max_attempts=RATE_LIMIT_MAX_ATTEMPTS,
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

    users = [r[0] for r in rows]

    return render_template("search.html", q=q, users=users)



############################################################
# DOWNLOAD
############################################################

@app.route("/download")
def download():
    base = os.path.abspath("files")
    filename = request.args.get("file", "readme.txt")

    path = os.path.abspath(
        os.path.join(base, filename)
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

    return render_template(
        "download.html",
        filename=filename,
        content=content
    )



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

    error = ""
    output = ""

    if not _valid_host(host):
        return render_template(
            "ping.html",
            host=host,
            error="Invalid host",
            output=""
        ), 400

    if PING_EXE is None:
        return render_template(
            "ping.html",
            host=host,
            error="ping is not available on this system",
            output=""
        ), 500

    # `host` was validated against a strict allowlist regex above.
    result = subprocess.run(  # nosec B603
        [PING_EXE, "-n", "1", host],
        capture_output=True,
        text=True
    )

    output = result.stdout

    return render_template(
        "ping.html",
        host=host,
        output=output,
        error=""
    )



############################################################
# REGISTER
############################################################

@app.route("/register", methods=["GET", "POST"])
@csrf_required
def register():
    message = ""
    error = ""

    if request.method == "POST":
        user = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""

        if not USERNAME_RE.fullmatch(user):
            return render_template(
                "register.html",
                error="Invalid username: 3-32 chars, letters/digits/underscore only",
                message="",
                csrf_token=get_csrf_token()
            ), 400

        if not is_valid_password(password):
            return render_template(
                "register.html",
                error="Invalid password: must be 8-128 characters",
                message="",
                csrf_token=get_csrf_token()
            ), 400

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
            message = "Account created successfully."

        except sqlite3.IntegrityError:
            return render_template(
                "register.html",
                error="User exists",
                message="",
                csrf_token=get_csrf_token()
            ), 409

    return render_template(
        "register.html",
        error=error,
        message=message,
        csrf_token=get_csrf_token()
    )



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
    return render_template(
        "error.html",
        code=404,
        title="Page not found",
        message="The page you requested could not be found."
    ), 404



############################################################
# CUSTOM 500 AND 429 PAGES (no stack traces exposed)
############################################################

@app.errorhandler(500)
def internal_error(e):
    return render_template(
        "error.html",
        code=500,
        title="Server error",
        message="An unexpected error occurred. Please try again later."
    ), 500


@app.errorhandler(429)
def too_many_requests(e):
    return render_template(
        "error.html",
        code=429,
        title="Too many requests",
        message="Too many requests. Please try again later."
    ), 429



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