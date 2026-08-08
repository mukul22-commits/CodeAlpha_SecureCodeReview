"""
Cross-Site Scripting (XSS) verification tests for the fixed implementation.

Target: fixed_app.py
Category: CWE-79 - Improper Neutralization of Input During Web Page Generation
"""
from urllib.parse import quote


def test_xss_escaped_in_search(client):
    payload = "<script>alert(1)</script>"
    rv = client.get("/search?q=" + quote(payload))
    body = rv.get_data(as_text=True)
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in body


def test_xss_variants_escaped_in_search(client):
    variants = [
        "<img src=x onerror=alert(1)>",
        "<svg/onload=alert(1)>",
        "javascript:alert(1)",
        "'';!--\"<XSS>=&{()}",
    ]
    for payload in variants:
        rv = client.get("/search?q=" + quote(payload))
        assert rv.status_code == 200
        body = rv.get_data(as_text=True)
        assert "<img src=x onerror=alert(1)>" not in body
        assert "<svg/onload=alert(1)>" not in body


def test_xss_escaped_in_login_error(client, csrf_token):
    payload = "<img src=x onerror=alert(1)>"
    rv = client.post(
        "/login",
        data={"username": payload, "password": "password123", "csrf_token": csrf_token},
    )
    body = rv.get_data(as_text=True)
    assert "<img src=x onerror=alert(1)>" not in body


def test_xss_username_cannot_be_registered(client, csrf_token):
    rv = client.post(
        "/register",
        data={
            "username": "bob<script>",
            "password": "SuperSecret1",
            "csrf_token": csrf_token,
        },
    )
    assert rv.status_code == 400


def test_dashboard_renders_username_safely(client, csrf_token, registered_user):
    username, password = registered_user
    rv = client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": csrf_token},
    )
    assert rv.status_code == 302
    rv = client.get("/dashboard")
    body = rv.get_data(as_text=True)
    assert username in body
    assert "<script>" not in body
