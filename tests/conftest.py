"""
Shared fixtures for the fixed_app.py security test suite.

Run from the repository root:
    python -m pytest tests/ -v
"""
import os
import sys
import tempfile

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)

_TEST_DB = os.path.join(tempfile.gettempdir(), "codealpha_test_secure.db")
if os.path.exists(_TEST_DB):
    os.remove(_TEST_DB)

os.environ["DB_PATH"] = _TEST_DB
os.environ["RATE_LIMIT_MAX_ATTEMPTS"] = "1000"

import pytest  # noqa: E402
import fixed_app  # noqa: E402

VALID_PASSWORD = "SuperSecret1"


@pytest.fixture(autouse=True)
def _reset_state():
    fixed_app._login_attempts.clear()
    with fixed_app.app.app_context():
        conn = fixed_app.get_db()
        conn.execute("DELETE FROM users")
        conn.commit()
    yield
    fixed_app._login_attempts.clear()


@pytest.fixture
def client():
    fixed_app.app.config.update(TESTING=True)
    with fixed_app.app.test_client() as c:
        yield c


@pytest.fixture
def csrf_token(client):
    client.get("/login")
    with client.session_transaction() as sess:
        return sess["csrf_token"]


@pytest.fixture
def register(client, csrf_token):
    def _register(username="alice", password=VALID_PASSWORD):
        return client.post(
            "/register",
            data={"username": username, "password": password, "csrf_token": csrf_token},
        )

    return _register


@pytest.fixture
def registered_user(client, register):
    rv = register()
    assert rv.status_code == 200
    return "alice", VALID_PASSWORD
