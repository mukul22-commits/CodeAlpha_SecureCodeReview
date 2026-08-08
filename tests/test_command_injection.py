"""
Command injection verification tests for the fixed implementation.

Target: fixed_app.py
Category: CWE-78 - Improper Neutralization of Special Elements in an OS Command
"""


def test_command_injection_metacharacters_blocked(client, csrf_token):
    payloads = (
        "8.8.8.8;whoami",
        "8.8.8.8|whoami",
        "8.8.8.8&whoami",
        "8.8.8.8&&whoami",
        "x;calc",
        "$(whoami)",
        "`whoami`",
        "8.8.8.8%0awhoami",
    )
    for payload in payloads:
        rv = client.post(
            "/ping",
            data={"host": payload, "csrf_token": csrf_token},
        )
        assert rv.status_code == 400, payload


def test_command_injection_blocked_on_get(client):
    for payload in ("8.8.8.8;whoami", "8.8.8.8|whoami", "8.8.8.8%3Bwhoami"):
        rv = client.get("/ping?host=" + payload)
        assert rv.status_code == 400, payload


def test_invalid_host_format_rejected(client):
    for host in ("-n", ".", "..", "a..b..c", "bad_host!", "8.8.8.8/24"):
        rv = client.get("/ping?host=" + host)
        assert rv.status_code == 400, host


def test_ping_valid_host_ok(client):
    rv = client.get("/ping?host=127.0.0.1")
    assert rv.status_code == 200
