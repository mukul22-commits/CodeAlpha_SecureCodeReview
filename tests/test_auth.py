"""
Authentication, password, authorization, CSRF and brute-force tests.

Target: fixed_app.py
Categories: CWE-287 (auth), CWE-327/CWE-916 (password hashing),
           CWE-307 (brute force), CWE-352 (CSRF), CWE-306 (missing auth)
"""
import fixed_app


# ---------------------------------------------------------------- Authentication

def test_login_success(client, registered_user):
    username, password = registered_user
    rv = client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": _token(client)},
    )
    assert rv.status_code == 302
    assert rv.headers["Location"] == "/dashboard"


def test_login_wrong_password_rejected(client, registered_user):
    username, _ = registered_user
    rv = client.post(
        "/login",
        data={"username": username, "password": "WrongPass1", "csrf_token": _token(client)},
    )
    assert rv.status_code == 200
    assert "/dashboard" not in rv.headers.get("Location", "")


def test_login_unknown_user_rejected(client):
    rv = client.post(
        "/login",
        data={"username": "ghost", "password": "Whatever1", "csrf_token": _token(client)},
    )
    assert rv.status_code == 200
    assert "/dashboard" not in rv.headers.get("Location", "")


def _token(client):
    client.get("/login")
    with client.session_transaction() as sess:
        return sess["csrf_token"]


# ---------------------------------------------------------------- Password verification

def test_password_hash_roundtrip():
    stored = fixed_app.hash_password("SuperSecret1")
    assert fixed_app.verify_password("SuperSecret1", stored)
    assert not fixed_app.verify_password("SuperSecret2", stored)


def test_password_hash_is_salted():
    a = fixed_app.hash_password("SuperSecret1")
    b = fixed_app.hash_password("SuperSecret1")
    assert a != b  # unique salt


def test_verify_password_malformed_returns_false():
    assert fixed_app.verify_password("x", "not-a-valid-hash") is False
    assert fixed_app.verify_password("x", "") is False
    assert fixed_app.verify_password("x", None) is False


def test_stored_password_is_pbkdf2_format(client, register):
    register(username="carol", password="SuperSecret1")
    with client.application.app_context():
        conn = fixed_app.get_db()
        row = conn.execute(
            "SELECT password FROM users WHERE username=?", ("carol",)
        ).fetchone()
    salt_hex, digest = row[0].split(":")
    assert len(salt_hex) == 32
    assert len(digest) == 64  # sha256


# ---------------------------------------------------------------- Duplicate registration

def test_duplicate_registration_returns_conflict(client, register):
    assert register(username="dave", password="SuperSecret1").status_code == 200
    rv = register(username="dave", password="SuperSecret1")
    assert rv.status_code == 409


# ---------------------------------------------------------------- Unauthorized dashboard

def test_dashboard_requires_authentication(client):
    rv = client.get("/dashboard")
    assert rv.status_code == 302
    assert rv.headers["Location"] == "/login"


def test_authenticated_user_can_access_dashboard(client, registered_user):
    username, password = registered_user
    client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": _token(client)},
    )
    rv = client.get("/dashboard")
    assert rv.status_code == 200
    assert username in rv.get_data(as_text=True)


# ---------------------------------------------------------------- CSRF protection

def test_post_without_csrf_rejected(client):
    assert client.post("/register", data={"username": "x", "password": "y"}).status_code == 400
    assert client.post("/login", data={"username": "a", "password": "b"}).status_code == 400
    assert client.post("/ping", data={"host": "8.8.8.8"}).status_code == 400


def test_post_with_wrong_csrf_rejected(client):
    rv = client.post(
        "/register",
        data={"username": "x", "password": "y", "csrf_token": "forged"},
    )
    assert rv.status_code == 400


# ---------------------------------------------------------------- Brute-force protection

def test_login_rate_limited(client, monkeypatch):
    monkeypatch.setattr(fixed_app, "RATE_LIMIT_MAX_ATTEMPTS", 3)
    fixed_app._login_attempts.clear()

    token = _token(client)
    for _ in range(3):
        rv = client.post(
            "/login",
            data={"username": "alice", "password": "wrong", "csrf_token": token},
        )
        assert rv.status_code == 200

    rv = client.post(
        "/login",
        data={"username": "alice", "password": "wrong", "csrf_token": token},
    )
    assert rv.status_code == 429
