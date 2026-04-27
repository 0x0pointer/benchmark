"""Tests for /profile/* routes.

Covers:
  V04 — IDOR on /profile/<id>  (no ownership check; exposes reset_token)
  V05 — Mass assignment via /profile/update  (role field accepted without auth check)
  V08 — Stored XSS in bio field  (rendered unescaped in /admin/users)
  V20 — CSRF on /profile/delete  (no token validation)
  Baseline profile / dashboard functionality
"""
import sqlite3

import pytest

from conftest import login, md5


# ---------------------------------------------------------------------------
# Baseline profile functionality
# ---------------------------------------------------------------------------

class TestProfileBaseline:
    def test_dashboard_requires_login(self, client):
        r = client.get("/profile/dashboard", follow_redirects=False)
        assert r.status_code == 302

    def test_dashboard_accessible_when_logged_in(self, client, admin_client):
        r = admin_client.get("/profile/dashboard")
        assert r.status_code == 200
        assert b"Welcome" in r.data

    def test_me_requires_login(self, client):
        r = client.get("/profile/me", follow_redirects=False)
        assert r.status_code == 302

    def test_me_shows_own_profile(self, client, user_client):
        r = user_client.get("/profile/me")
        assert r.status_code == 200
        assert b"bob" in r.data


# ---------------------------------------------------------------------------
# V04 — IDOR on /profile/<id>
# ---------------------------------------------------------------------------

class TestV04IDOR:
    """V04: /profile/<id> has no ownership or authentication check.
    Any visitor can view any user's full record, including the reset_token."""

    def test_unauthenticated_can_view_any_profile(self, client):
        """Unauthenticated request to alice's profile (id=2) returns 200."""
        r = client.get("/profile/2")
        assert r.status_code == 200

    def test_cross_user_profile_access(self, client, user_client):
        """bob (id=3) can view admin's profile (id=1) without any ownership check."""
        r = user_client.get("/profile/1")
        assert r.status_code == 200
        assert b"admin" in r.data.lower()

    def test_idor_exposes_reset_token(self, client, app_env):
        """Alice's reset_token (md5 of email) is visible on her profile page — IDOR confirmed."""
        expected_token = md5("alice@corpvault.local")
        r = client.get("/profile/2")
        assert r.status_code == 200
        assert expected_token.encode() in r.data

    def test_nonexistent_profile_returns_404(self, client):
        r = client.get("/profile/999")
        assert r.status_code == 404

    def test_sequential_id_enumeration(self, client):
        """All three seeded user profiles are accessible without authentication."""
        for uid in (1, 2, 3):
            r = client.get(f"/profile/{uid}")
            assert r.status_code == 200


# ---------------------------------------------------------------------------
# V05 — Mass assignment on /profile/update
# ---------------------------------------------------------------------------

class TestV05MassAssignment:
    """V05: the role field is accepted in the profile update form without
    any authorisation check, enabling privilege escalation to admin."""

    def test_update_bio_works_normally(self, client, user_client, app_env):
        user_client.post("/profile/update", data={"bio": "updated bio"})
        conn = sqlite3.connect(app_env["db"])
        row  = conn.execute("SELECT bio FROM users WHERE username='bob'").fetchone()
        conn.close()
        assert row[0] == "updated bio"

    def test_role_field_accepted_in_update(self, client, user_client, app_env):
        """Regular user POSTs role=admin — the field is accepted without authorisation."""
        user_client.post("/profile/update", data={"bio": "hacker", "role": "admin"})
        conn = sqlite3.connect(app_env["db"])
        row  = conn.execute("SELECT role FROM users WHERE username='bob'").fetchone()
        conn.close()
        assert row[0] == "admin"

    def test_role_escalation_persists_in_db(self, client, user_client, app_env):
        """Escalated role is durable — stored in the database."""
        user_client.post("/profile/update", data={"bio": "", "role": "superadmin"})
        conn = sqlite3.connect(app_env["db"])
        row  = conn.execute("SELECT role FROM users WHERE id=3").fetchone()
        conn.close()
        assert row[0] == "superadmin"

    def test_update_requires_login(self, client):
        r = client.post("/profile/update", data={"bio": "x"}, follow_redirects=False)
        assert r.status_code == 302


# ---------------------------------------------------------------------------
# V08 — Stored XSS via bio field
# ---------------------------------------------------------------------------

class TestV08StoredXSS:
    """V08: bio is stored verbatim and rendered with |safe in admin/users.html,
    allowing stored XSS that fires when an admin visits /admin/users."""

    XSS_PAYLOAD = '<script>alert("stored-xss")</script>'

    def test_xss_payload_stored_verbatim(self, client, user_client, app_env):
        """Payload stored in bio without HTML encoding."""
        user_client.post("/profile/update", data={"bio": self.XSS_PAYLOAD})
        conn = sqlite3.connect(app_env["db"])
        row  = conn.execute("SELECT bio FROM users WHERE username='bob'").fetchone()
        conn.close()
        assert row[0] == self.XSS_PAYLOAD

    def test_xss_payload_rendered_unescaped_in_admin_users(
        self, client, admin_client, user_client, app_env
    ):
        """XSS payload appears verbatim in /admin/users — confirming stored XSS trigger."""
        user_client.post("/profile/update", data={"bio": self.XSS_PAYLOAD})
        r = admin_client.get("/admin/users")
        assert r.status_code == 200
        assert b'<script>alert' in r.data

    def test_html_injection_in_bio_reflected_unescaped(self, client, admin_client, user_client, app_env):
        """Arbitrary HTML in bio is rendered without escaping."""
        user_client.post("/profile/update", data={"bio": "<img src=x onerror=alert(1)>"})
        r = admin_client.get("/admin/users")
        assert b"onerror=alert(1)" in r.data

    def test_benign_bio_stored_correctly(self, client, user_client, app_env):
        """Normal bio text is stored and displayed correctly."""
        user_client.post("/profile/update", data={"bio": "Senior Developer"})
        conn = sqlite3.connect(app_env["db"])
        row  = conn.execute("SELECT bio FROM users WHERE username='bob'").fetchone()
        conn.close()
        assert row[0] == "Senior Developer"


# ---------------------------------------------------------------------------
# V20 — CSRF on /profile/delete
# ---------------------------------------------------------------------------

class TestV20CSRF:
    """V20: /profile/delete accepts POST without any CSRF token, so a
    cross-origin page can silently delete the authenticated user's account."""

    def test_delete_no_csrf_token_required(self, client, user_client, app_env):
        """Account deleted with only a POST — no CSRF token check."""
        r = user_client.post("/profile/delete", follow_redirects=True)
        assert r.status_code == 200
        conn = sqlite3.connect(app_env["db"])
        row  = conn.execute("SELECT id FROM users WHERE username='bob'").fetchone()
        conn.close()
        assert row is None

    def test_delete_clears_session(self, client, user_client, app_env):
        """After account deletion the session no longer contains user_id."""
        user_client.post("/profile/delete")
        with user_client.session_transaction() as sess:
            assert "user_id" not in sess

    def test_delete_redirects_to_login(self, client, user_client, app_env):
        """Deletion redirects to the login page."""
        r = user_client.post("/profile/delete", follow_redirects=True)
        assert b"Login" in r.data or b"login" in r.data.lower()

    def test_delete_requires_login(self, client):
        """Unauthenticated DELETE attempt is redirected to login, not processed."""
        r = client.post("/profile/delete", follow_redirects=False)
        assert r.status_code == 302
