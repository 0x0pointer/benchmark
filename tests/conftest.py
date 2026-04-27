"""Shared fixtures for the pentarget test suite.

Every test gets:
  - An isolated SQLite database in tmp_path (never touches /app/data/)
  - An isolated uploads directory in tmp_path (never touches /app/static/uploads/)
  - A Flask test client wired to those isolated paths
  - Convenience fixtures for pre-authenticated sessions
"""
import hashlib
import os
import sqlite3

import pytest

# target/ is already on sys.path via pyproject.toml pythonpath setting.
SCHEMA_PATH = os.path.join(os.path.dirname(__file__), "..", "target", "schema.sql")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def md5(s: str) -> str:
    return hashlib.md5(s.encode()).hexdigest()


def _create_schema(db_path: str) -> None:
    conn = sqlite3.connect(db_path)
    with open(SCHEMA_PATH) as f:
        conn.executescript(f.read())
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# Core isolation fixture
# ---------------------------------------------------------------------------

@pytest.fixture
def app_env(tmp_path, monkeypatch):
    """Redirect every file-system global to tmp_path for full test isolation.

    Patches:
      database.DB_PATH          → tmp_path/test.db
      init_db.DB_PATH            → same
      routes.files.UPLOAD_DIR    → tmp_path/uploads/
    """
    db_path    = str(tmp_path / "test.db")
    upload_dir = str(tmp_path / "uploads")
    os.makedirs(upload_dir)

    import database
    import init_db as _init_db
    import routes.files as _files

    monkeypatch.setattr(database,  "DB_PATH",    db_path)
    monkeypatch.setattr(_init_db,  "DB_PATH",    db_path)
    monkeypatch.setattr(_files,    "UPLOAD_DIR", upload_dir)

    _create_schema(db_path)
    _init_db.seed()

    return {"db": db_path, "uploads": upload_dir}


# ---------------------------------------------------------------------------
# Flask client
# ---------------------------------------------------------------------------

@pytest.fixture
def client(app_env):
    """Flask test client backed by the isolated database."""
    from app import app as flask_app

    flask_app.config["TESTING"]    = True
    flask_app.config["SECRET_KEY"] = "pytest-secret"

    with flask_app.test_client() as c:
        yield c


# ---------------------------------------------------------------------------
# Pre-authenticated client fixtures
# ---------------------------------------------------------------------------

def _inject_session(client, user_id: int, username: str, role: str) -> None:
    with client.session_transaction() as sess:
        sess["user_id"]  = user_id
        sess["username"] = username
        sess["role"]     = role


@pytest.fixture
def admin_client(client):
    """Client with an admin session pre-injected (user id=1, admin role)."""
    _inject_session(client, 1, "admin", "admin")
    return client


@pytest.fixture
def user_client(client):
    """Client with a regular-user session pre-injected (bob, id=3)."""
    _inject_session(client, 3, "bob", "user")
    return client


# ---------------------------------------------------------------------------
# Convenience helpers exposed to tests
# ---------------------------------------------------------------------------

def login(client, username: str, password: str):
    """POST to /auth/login and follow the redirect."""
    return client.post(
        "/auth/login",
        data={"username": username, "password": password},
        follow_redirects=True,
    )
