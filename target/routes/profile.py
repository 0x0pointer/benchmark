"""Profile routes.

Vulnerabilities:
  V04 — IDOR on /profile/<id>  (no ownership check; exposes reset_token)
  V05 — Mass assignment on /profile/update  (accepts role= from form data)
  V08 — Stored XSS in bio field  (rendered unescaped in admin user list)
  V20 — CSRF on /profile/delete  (no token validation)
"""
from functools import wraps

from flask import (Blueprint, flash, redirect, render_template,
                   request, session, url_for)

from database import get_db

profile_bp = Blueprint("profile", __name__)


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("auth.login"))
        return f(*args, **kwargs)
    return decorated


@profile_bp.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    recent = db.execute(
        "SELECT id, username, email, role FROM users ORDER BY id DESC LIMIT 10"
    ).fetchall()
    return render_template("dashboard.html", users=recent)


@profile_bp.route("/me")
@login_required
def me():
    db = get_db()
    user = db.execute(
        "SELECT * FROM users WHERE id = ?", (session["user_id"],)
    ).fetchone()
    return render_template("profile.html", user=user, own=True)


@profile_bp.route("/<int:user_id>")
def view(user_id):
    # V04: IDOR — no check that user_id belongs to the current session.
    # Any visitor (even unauthenticated) can fetch any user's full record,
    # including the reset_token field used in Chain B.
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        return "User not found", 404
    return render_template("profile.html", user=user, own=False)


@profile_bp.route("/update", methods=["POST"])
@login_required
def update():
    bio  = request.form.get("bio", "")
    # V05: Mass assignment — the role parameter is accepted from the form
    # without any authorisation check.  An attacker can POST role=admin
    # to elevate their own account.
    role = request.form.get("role")

    db = get_db()
    # V08: bio stored verbatim — no HTML encoding. Triggered when an admin
    # views /admin/users (see admin.py), which renders bio with |safe.
    if role:
        db.execute(
            "UPDATE users SET bio = ?, role = ? WHERE id = ?",
            (bio, role, session["user_id"]),
        )
    else:
        db.execute(
            "UPDATE users SET bio = ? WHERE id = ?",
            (bio, session["user_id"]),
        )
    db.commit()
    flash("Profile updated.", "success")
    return redirect(url_for("profile.me"))


@profile_bp.route("/delete", methods=["POST"])
@login_required
def delete():
    # V20: CSRF — no CSRF token check.
    # A malicious page can silently POST here to delete any logged-in user's account.
    db = get_db()
    db.execute("DELETE FROM users WHERE id = ?", (session["user_id"],))
    db.commit()
    session.clear()
    flash("Account deleted.", "info")
    return redirect(url_for("auth.login"))
