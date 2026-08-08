"""
Path traversal verification tests for the fixed implementation.

Target: fixed_app.py
Category: CWE-22 - Improper Limitation of a Pathname to a Restricted Directory
"""


def test_download_blocked_outside_base(client):
    payloads = (
        "../../../../Windows/win.ini",
        "../../../../etc/passwd",
        "../../../app_secure.db",
        "..%2f..%2f..%2f..%2fWindows%2fwin.ini",
        "/etc/passwd",
    )
    for payload in payloads:
        rv = client.get("/download?file=" + payload)
        assert rv.status_code in (403, 404), payload


def test_download_parent_escape_blocked(client):
    rv = client.get("/download?file=../readme.txt")
    assert rv.status_code in (403, 404)


def test_download_allowed_inside_base(client):
    rv = client.get("/download?file=readme.txt")
    assert rv.status_code == 200
    assert "CodeAlpha" in rv.get_data(as_text=True)


def test_download_missing_file_404(client):
    rv = client.get("/download?file=nope.txt")
    assert rv.status_code == 404


def test_download_directory_request_404(client):
    rv = client.get("/download?file=readme.txt/..")
    assert rv.status_code in (403, 404)
