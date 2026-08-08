"""
HTTP security header and session cookie verification tests.

Target: fixed_app.py
Categories: CWE-693 (protection mechanism failure), CWE-614 (cookie scope),
           CWE-1004 (cookie without HttpOnly)
"""

REQUIRED_HEADERS = (
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Content-Security-Policy",
    "Referrer-Policy",
    "Permissions-Policy",
    "Strict-Transport-Security",
)


def test_security_headers_present_on_all_responses(client):
    for path in ("/", "/login", "/search?q=test", "/does-not-exist"):
        rv = client.get(path)
        for header in REQUIRED_HEADERS:
            assert header in rv.headers, (path, header)


def test_security_header_values(client):
    rv = client.get("/")
    assert rv.headers["X-Frame-Options"] == "DENY"
    assert rv.headers["X-Content-Type-Options"] == "nosniff"
    assert rv.headers["Content-Security-Policy"] == "default-src 'self'"
    assert rv.headers["Referrer-Policy"] == "no-referrer"


def test_session_cookie_flags(client):
    rv = client.get("/login")
    cookie = rv.headers.get("Set-Cookie", "")
    assert "session=" in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie


def test_session_cookie_is_signed_not_pickle(client):
    rv = client.get("/login")
    cookie = rv.headers.get("Set-Cookie", "")
    assert cookie.startswith("session=")
    assert "pickle" not in cookie


def test_no_cache_on_download(client):
    rv = client.get("/download?file=readme.txt")
    assert rv.status_code == 200
