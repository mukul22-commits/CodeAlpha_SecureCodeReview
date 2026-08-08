"""
Route-level and error-handling verification tests.

Target: fixed_app.py
Categories: CWE-404 (improper resource shutdown / missing handling),
           CWE-209 (info exposure via error messages), CWE-20 (input validation)
"""
import fixed_app


def test_home_route_ok(client):
    rv = client.get("/")
    assert rv.status_code == 200


def test_404_custom_page(client):
    rv = client.get("/does-not-exist")
    assert rv.status_code == 404
    body = rv.get_data(as_text=True)
    assert "could not be found" in body
    assert "Traceback" not in body


def test_debug_endpoint_removed(client):
    rv = client.get("/debug")
    assert rv.status_code == 404


def test_500_handler_has_no_stacktrace():
    with fixed_app.app.test_request_context("/"):
        html, code = fixed_app.internal_error(Exception("boom"))
    assert code == 500
    assert "boom" not in html
    assert "Traceback" not in html
    assert "An unexpected error occurred" in html


def test_429_handler():
    with fixed_app.app.test_request_context("/"):
        html, code = fixed_app.too_many_requests(Exception("rate"))
    assert code == 429
    assert "Too many requests" in html


# ---------------------------------------------------------------- Malformed input

def test_register_username_validation(client):
    bad = ("a", "ab", "a" * 33, "<script>", "user name", "user;name", "x'--")
    for username in bad:
        rv = _register(client, username, "SuperSecret1")
        assert rv.status_code == 400, username


def test_register_password_validation(client):
    assert _register(client, "dave", "short").status_code == 400
    assert _register(client, "dave", "").status_code == 400
    assert _register(client, "dave", "A" * 129).status_code == 400


def test_login_malformed_username_no_crash(client):
    rv = _login(client, "<script>", "password123")
    assert rv.status_code == 200
    assert "/dashboard" not in rv.headers.get("Location", "")


def test_search_input_length_capped(client):
    rv = client.get("/search?q=" + ("a" * 5000))
    assert rv.status_code == 200


def test_missing_form_fields_no_500(client):
    rv = client.post("/login", data={})
    assert rv.status_code == 400  # CSRF rejection, not a 500 crash
    rv = client.post("/register", data={})
    assert rv.status_code == 400


def _token(client):
    client.get("/login")
    with client.session_transaction() as sess:
        return sess["csrf_token"]


def _register(client, username, password):
    return client.post(
        "/register",
        data={"username": username, "password": password, "csrf_token": _token(client)},
    )


def _login(client, username, password):
    return client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": _token(client)},
    )
