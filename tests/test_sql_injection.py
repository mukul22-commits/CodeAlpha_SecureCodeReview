"""
SQL injection verification tests for the fixed implementation.

Target: fixed_app.py
Category: CWE-89 - SQL Injection
"""
import pytest


def test_login_sqli_auth_bypass_rejected(client, csrf_token, registered_user):
    for payload in ("' OR 1=1 --", "' OR '1'='1", "' OR '1'='1' --"):
        rv = client.post(
            "/login",
            data={"username": payload, "password": "anything", "csrf_token": csrf_token},
        )
        assert rv.status_code == 200
        assert "/dashboard" not in rv.headers.get("Location", "")


def test_search_parameterized_no_sqli_error(client):
    payloads = ("test' OR '1'='1", "test' --", "%' OR '1'='1' --")
    for payload in payloads:
        rv = client.get("/search?q=" + payload)
        assert rv.status_code == 200
        body = rv.get_data(as_text=True)
        assert "OperationalError" not in body
        assert "Traceback" not in body


def test_register_sqli_payload_rejected(client, csrf_token):
    rv = client.post(
        "/register",
        data={
            "username": "'; DROP TABLE users; --",
            "password": "SuperSecret1",
            "csrf_token": csrf_token,
        },
    )
    assert rv.status_code == 400


def test_sqli_payload_cannot_corrupt_database(client, csrf_token):
    rv = client.post(
        "/register",
        data={
            "username": "alice' OR '1'='1",
            "password": "SuperSecret1",
            "csrf_token": csrf_token,
        },
    )
    assert rv.status_code == 400
    with client.application.app_context():
        from fixed_app import get_db
        conn = get_db()
        tables = [
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        ]
    assert "users" in tables
