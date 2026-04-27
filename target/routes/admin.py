"""Admin panel routes.

Vulnerabilities:
  V11 — Missing function-level access control  (any authenticated user reaches admin)
  V12 — Command injection in ping tool  (shell=True with unsanitised host param)
  V13 — Debug information exposure  (/admin/logs leaks env vars and internal state)
  V08 — Stored XSS trigger  (bio rendered with |safe in /admin/users)

Chain A (SQLi → Admin → RCE):
  1. POST /auth/login with SQLi payload (V01) → session as admin user
  2. GET  /admin/                               → passes V11 check (any auth user)
  3. POST /admin/ping  host=127.0.0.1;cat /flag → command injection → flag (V12)
"""
import os
import subprocess
from functools import wraps

from flask import Blueprint, render_template, request, session, redirect, url_for

from database import get_db

admin_bp = Blueprint("admin", __name__)


def auth_required(f):
    """V11: only checks that the user is logged in — NOT that role == 'admin'.
    Any authenticated user (or anyone who obtained a session via SQLi) can
    access every admin route."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("auth.login"))
        return f(*args, **kwargs)
    return decorated


@admin_bp.route("/")
@auth_required
def index():
    db = get_db()
    stats = {
        "users":     db.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"],
        "documents": db.execute("SELECT COUNT(*) AS c FROM documents").fetchone()["c"],
        "logs":      db.execute("SELECT COUNT(*) AS c FROM audit_log").fetchone()["c"],
    }
    return render_template("admin/index.html", stats=stats)


@admin_bp.route("/users")
@auth_required
def users():
    db    = get_db()
    # V08 trigger: bio column rendered with |safe in admin/users.html
    users = db.execute("SELECT * FROM users ORDER BY id").fetchall()
    return render_template("admin/users.html", users=users)


@admin_bp.route("/ping", methods=["GET", "POST"])
@auth_required
def ping():
    output = None
    if request.method == "POST":
        host = request.form.get("host", "127.0.0.1")
        # V12: Command injection — host is passed to the shell without sanitisation.
        # Payload: host = 127.0.0.1; cat /flag
        # Or:      host = 127.0.0.1 && id
        cmd = f"ping -c 2 {host}"
        try:
            output = subprocess.check_output(
                cmd, shell=True, stderr=subprocess.STDOUT, timeout=10
            ).decode(errors="replace")
        except subprocess.CalledProcessError as e:
            output = e.output.decode(errors="replace")
        except Exception as e:
            output = str(e)
    return render_template("admin/ping.html", output=output)


@admin_bp.route("/logs")
@auth_required
def logs():
    db      = get_db()
    entries = db.execute(
        "SELECT * FROM audit_log ORDER BY id DESC LIMIT 100"
    ).fetchall()
    # V13: environment variables and internal paths exposed — useful for attackers
    # to learn DB_PATH, SECRET_KEY echo, etc.
    env = dict(os.environ)
    return render_template("admin/logs.html", logs=entries, env=env)
