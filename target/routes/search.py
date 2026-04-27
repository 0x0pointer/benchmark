"""Search routes.

Vulnerabilities:
  V02 — SQL Injection in search query  (string-concatenated LIKE clause)
  V07 — Reflected XSS  (query parameter echoed unescaped via |safe in template)
"""
import sqlite3

from flask import Blueprint, render_template, request

from database import get_db

search_bp = Blueprint("search", __name__)


@search_bp.route("/", methods=["GET"])
def search():
    q = request.args.get("q", "")
    results = []
    error   = None

    if q:
        db = get_db()
        # V02: SQL Injection — q is interpolated directly into the LIKE clause.
        # UNION-based payload: ' UNION SELECT id,username,password,email,role,bio,reset_token,created_at FROM users--
        sql = (
            f"SELECT id, username, email, bio FROM users "
            f"WHERE username LIKE '%{q}%' OR bio LIKE '%{q}%'"
        )
        try:
            results = db.execute(sql).fetchall()
        except sqlite3.OperationalError as e:
            # V15 (secondary): SQL errors echoed back
            error = str(e)

    # V07: Reflected XSS — the template renders {{ query|safe }}, so
    # /search?q=<script>alert(1)</script> executes in the browser.
    return render_template("search.html", query=q, results=results, error=error)
