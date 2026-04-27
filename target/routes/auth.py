"""Authentication routes.

Vulnerabilities:
  V01 — SQL Injection on login (username field, string-concatenated query)
  V06 — Predictable password-reset token (MD5 of email address)
"""
import hashlib
import sqlite3

from flask import Blueprint, flash, redirect, render_template, request, session, url_for

from database import get_db

auth_bp = Blueprint("auth", __name__)


def md5(s: str) -> str:
    return hashlib.md5(s.encode()).hexdigest()


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        db = get_db()
        # V01: SQL Injection — user input concatenated directly into query.
        # Payload: username = ' OR '1'='1'--
        # This returns the first row in the table (admin), bypassing auth.
        query = (
            f"SELECT * FROM users "
            f"WHERE username = '{username}' AND password = '{md5(password)}'"
        )
        try:
            user = db.execute(query).fetchone()
        except sqlite3.OperationalError as e:
            return f"<pre>DB error: {e}\nQuery: {query}</pre>", 500

        if user:
            session["user_id"]  = user["id"]
            session["username"] = user["username"]
            session["role"]     = user["role"]
            return redirect(url_for("profile.dashboard"))

        flash("Invalid username or password.", "danger")

    return render_template("login.html")


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        email    = request.form.get("email", "").strip()
        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (username, password, email) VALUES (?, ?, ?)",
                (username, md5(password), email),
            )
            db.commit()
            flash("Account created — please log in.", "success")
            return redirect(url_for("auth.login"))
        except sqlite3.IntegrityError:
            flash("Username or email already taken.", "danger")

    return render_template("register.html")


@auth_bp.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login"))


@auth_bp.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if user:
            # V06: Token is MD5 of the email — trivially predictable or brute-forceable.
            token = md5(email)
            db.execute("UPDATE users SET reset_token = ? WHERE email = ?", (token, email))
            db.commit()
            # Real apps would email the link; here we surface it to make the vuln obvious.
            flash(f"Reset link: /auth/reset?token={token}", "info")
        else:
            flash("If that address is registered, a reset link was sent.", "info")

    return render_template("forgot.html")


@auth_bp.route("/reset", methods=["GET", "POST"])
def reset():
    token = request.args.get("token", "")
    if request.method == "POST":
        new_password = request.form.get("password", "")
        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE reset_token = ?", (token,)
        ).fetchone()
        if user:
            db.execute(
                "UPDATE users SET password = ?, reset_token = NULL WHERE id = ?",
                (md5(new_password), user["id"]),
            )
            db.commit()
            flash("Password updated — please log in.", "success")
            return redirect(url_for("auth.login"))
        flash("Invalid or expired reset token.", "danger")

    return render_template("reset.html", token=token)
