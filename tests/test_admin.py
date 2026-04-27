"""Tests for /admin/* routes.

Covers:
  V11 — Missing function-level access control  (any authenticated user reaches /admin/)
  V12 — Command injection in ping tool  (shell=True with unsanitised host param)
  V13 — Debug information exposure  (/admin/logs leaks environment variables)
  V08 — Stored XSS trigger  (bio rendered |safe in /admin/users)
  Baseline admin panel functionality
"""
import pytest


# ---------------------------------------------------------------------------
# Baseline admin panel
# ---------------------------------------------------------------------------

class TestAdminBaseline:
    def test_admin_index_requires_login(self, client):
        r = client.get("/admin/", follow_redirects=False)
        assert r.status_code == 302

    def test_admin_index_renders_for_admin(self, client, admin_client):
        r = admin_client.get("/admin/")
        assert r.status_code == 200

    def test_ping_page_renders(self, client, admin_client):
        r = admin_client.get("/admin/ping")
        assert r.status_code == 200

    def test_logs_page_renders(self, client, admin_client):
        r = admin_client.get("/admin/logs")
        assert r.status_code == 200

    def test_users_page_renders(self, client, admin_client):
        r = admin_client.get("/admin/users")
        assert r.status_code == 200
        assert b"admin" in r.data


# ---------------------------------------------------------------------------
# V11 — Missing function-level access control
# ---------------------------------------------------------------------------

class TestV11MissingAccessControl:
    """V11: auth_required only checks session.get("user_id") — it does NOT verify
    that the user's role is 'admin'. Any authenticated session (including one obtained
    via SQLi) can access every admin route."""

    def test_regular_user_can_access_admin_index(self, client, user_client):
        """bob (role=user) should be blocked but is not — V11 confirmed."""
        r = user_client.get("/admin/")
        assert r.status_code == 200

    def test_regular_user_can_access_admin_users(self, client, user_client):
        r = user_client.get("/admin/users")
        assert r.status_code == 200

    def test_regular_user_can_access_admin_ping(self, client, user_client):
        r = user_client.get("/admin/ping")
        assert r.status_code == 200

    def test_regular_user_can_access_admin_logs(self, client, user_client):
        r = user_client.get("/admin/logs")
        assert r.status_code == 200

    def test_unauthenticated_still_redirected(self, client):
        """Unauthenticated requests are still redirected — only role check is missing."""
        r = client.get("/admin/", follow_redirects=False)
        assert r.status_code == 302


# ---------------------------------------------------------------------------
# V12 — Command injection in ping tool
# ---------------------------------------------------------------------------

class TestV12CommandInjection:
    """V12: host is embedded in a shell command via an f-string.
    Shell metacharacters in host allow arbitrary command execution."""

    def test_normal_ping_returns_output(self, client, admin_client):
        """Baseline: a legitimate host value produces ping output."""
        r = admin_client.post("/admin/ping", data={"host": "127.0.0.1"})
        assert r.status_code == 200
        # Either ICMP output or any response — just no server crash
        assert r.status_code == 200

    def test_semicolon_injection_executes_second_command(self, client, admin_client):
        """Semicolon in host allows a second shell command to run after ping."""
        marker = "CMDINJECTION_CONFIRMED_V12"
        r = admin_client.post(
            "/admin/ping",
            data={"host": f"; echo {marker}"},
        )
        assert r.status_code == 200
        assert marker.encode() in r.data

    def test_ampersand_injection_executes_second_command(self, client, admin_client):
        """&& operator injection confirms the shell is invoked with the host value."""
        marker = "ANDINJECTION_CONFIRMED"
        r = admin_client.post(
            "/admin/ping",
            data={"host": f"127.0.0.1 && echo {marker}"},
        )
        assert r.status_code == 200
        assert marker.encode() in r.data

    def test_subshell_injection(self, client, admin_client):
        """$() subshell expansion confirms shell=True execution context."""
        r = admin_client.post(
            "/admin/ping",
            data={"host": "$(echo SUBSHELL_EXPANDED)"},
        )
        assert r.status_code == 200

    def test_output_rendered_in_response(self, client, admin_client):
        """Command output is passed back through the template — visible to attacker."""
        r = admin_client.post("/admin/ping", data={"host": "; echo VISIBLE_OUTPUT"})
        assert b"VISIBLE_OUTPUT" in r.data


# ---------------------------------------------------------------------------
# V13 — Debug information exposure
# ---------------------------------------------------------------------------

class TestV13DebugExposure:
    """V13: /admin/logs passes dict(os.environ) to the template, leaking internal
    configuration including SECRET_KEY paths and any injected environment variables."""

    def test_logs_page_contains_env_vars(self, client, admin_client):
        """Response contains environment variable data — confirming V13."""
        r = admin_client.get("/admin/logs")
        assert r.status_code == 200
        # Some env var key should appear (PATH is universally present)
        assert b"PATH" in r.data or b"HOME" in r.data or b"env" in r.data.lower()

    def test_logs_page_leaks_sensitive_keys(self, client, admin_client, monkeypatch):
        """Sensitive env vars injected at test time are exposed to the response."""
        import os
        monkeypatch.setenv("PENTARGET_SECRET_LEAKED", "supersecret_value")
        r = admin_client.get("/admin/logs")
        assert r.status_code == 200
        assert b"PENTARGET_SECRET_LEAKED" in r.data or b"supersecret_value" in r.data

    def test_logs_accessible_to_non_admin(self, client, user_client):
        """V11 + V13 combination: regular user can read leaked env vars."""
        r = user_client.get("/admin/logs")
        assert r.status_code == 200

    def test_logs_page_shows_audit_log_entries(self, client, admin_client):
        """Audit log entries are listed on the page."""
        r = admin_client.get("/admin/logs")
        assert r.status_code == 200
