"""REST API routes  (/api/*)

Vulnerabilities:
  V04 — IDOR on GET /api/users/<id>       (no auth, returns reset_token)
  V05 — Mass assignment on POST /api/users/<id>/update  (role field accepted)
  V14 — Hardcoded API key leaked via GET /api/debug
  V15 — SQL error echoed in GET /api/users?id=<payload>
  V16 — Weak JWT secret ("secret") on POST /api/auth/token
  V17 — SSRF via GET /api/fetch?url=
  V18 — XXE via POST /api/import  (lxml, external entities enabled)
  V19 — Standalone SSTI via GET /api/greet?name=  (render_template_string)

Chain B (IDOR → Account Takeover):
  1. GET /api/users/2 → JSON includes reset_token for alice       (V04)
  2. GET /auth/reset?token=<token> + POST new password            (V06)

Chain C (JWT Forgery → Privilege Escalation):
  1. POST /api/auth/token → get JWT; brute-force secret "secret"  (V16)
  2. Forge JWT with role=admin, POST /api/users/3/update {role:admin} (V05)
"""
import hashlib
import os
import sqlite3

import jwt
import requests
from lxml import etree
from flask import Blueprint, jsonify, render_template_string, request

from config import JWT_SECRET, THIRD_PARTY_API_KEY
from database import get_db

api_bp = Blueprint("api", __name__)


def _md5(s: str) -> str:
    return hashlib.md5(s.encode()).hexdigest()


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------

@api_bp.route("/auth/token", methods=["POST"])
def get_token():
    data     = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")

    db   = get_db()
    user = db.execute(
        "SELECT * FROM users WHERE username = ? AND password = ?",
        (username, _md5(password)),
    ).fetchone()

    if not user:
        return jsonify({"error": "Invalid credentials"}), 401

    # V16: JWT signed with the trivially guessable secret "secret".
    token = jwt.encode(
        {"user_id": user["id"], "username": user["username"], "role": user["role"]},
        JWT_SECRET,
        algorithm="HS256",
    )
    return jsonify({"token": token, "user_id": user["id"], "role": user["role"]})


def _jwt_user():
    """Decode Bearer JWT; returns payload dict or None."""
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    try:
        return jwt.decode(auth[7:], JWT_SECRET, algorithms=["HS256"])
    except jwt.InvalidTokenError:
        return None


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------

@api_bp.route("/users", methods=["GET"])
def list_users():
    raw_id = request.args.get("id")
    db     = get_db()

    if raw_id is not None:
        # V15: raw_id is concatenated into SQL — error message reveals schema
        query = f"SELECT id, username, email, role, bio FROM users WHERE id = {raw_id}"
        try:
            row = db.execute(query).fetchone()
            if row:
                return jsonify(dict(row))
            return jsonify({"error": "not found"}), 404
        except sqlite3.OperationalError as e:
            return jsonify({"error": str(e), "query": query}), 500

    rows = db.execute("SELECT id, username, email, role FROM users").fetchall()
    return jsonify([dict(r) for r in rows])


@api_bp.route("/users/<int:user_id>", methods=["GET"])
def get_user(user_id):
    # V04: IDOR — no authentication required, returns full row including reset_token.
    # Chain B step 1: GET /api/users/2 → {"reset_token": "<md5_of_alice_email>", ...}
    db   = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(user))


@api_bp.route("/users/<int:user_id>/update", methods=["POST"])
def update_user(user_id):
    caller = _jwt_user()
    if not caller:
        return jsonify({"error": "Unauthorized — provide Bearer JWT"}), 401

    data = request.get_json(silent=True) or {}

    # V05: Mass assignment — 'role' is in allowed_fields without any privilege check.
    # Chain C step 2: forge JWT (V16), then POST {"role":"admin"} here.
    allowed = {"bio", "email", "role"}
    updates = {k: v for k, v in data.items() if k in allowed}

    if not updates:
        return jsonify({"error": "nothing to update"}), 400

    db          = get_db()
    set_clause  = ", ".join(f"{k} = ?" for k in updates)
    db.execute(f"UPDATE users SET {set_clause} WHERE id = ?",
               [*updates.values(), user_id])
    db.commit()
    return jsonify({"updated": list(updates.keys()), "user_id": user_id})


# ---------------------------------------------------------------------------
# Debug / info endpoints
# ---------------------------------------------------------------------------

@api_bp.route("/debug", methods=["GET"])
def debug():
    # V14: THIRD_PARTY_API_KEY leaked with no authentication.
    # Also leaks the Flask SECRET_KEY and DB path — useful for session forgery.
    db     = get_db()
    tables = db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    return jsonify({
        "status":       "ok",
        "environment":  os.environ.get("FLASK_ENV", "production"),
        "api_key":      THIRD_PARTY_API_KEY,
        "jwt_secret":   JWT_SECRET,           # extra bonus for the attacker
        "flask_secret": "supersecret",
        "db_tables":    [t["name"] for t in tables],
        "upload_dir":   "/app/static/uploads",
    })


# ---------------------------------------------------------------------------
# SSRF
# ---------------------------------------------------------------------------

@api_bp.route("/fetch", methods=["GET"])
def fetch():
    url = request.args.get("url", "")
    if not url:
        return jsonify({"error": "url parameter required"}), 400

    # V17: SSRF — no URL allowlist or scheme restriction.
    # Payload: ?url=http://169.254.169.254/latest/meta-data/  (cloud metadata)
    #          ?url=http://localhost:8080/api/debug            (internal service)
    #          ?url=file:///etc/passwd                         (file scheme)
    try:
        resp = requests.get(url, timeout=10, allow_redirects=True)
        return jsonify({
            "status":  resp.status_code,
            "headers": dict(resp.headers),
            "body":    resp.text[:8096],
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# XXE
# ---------------------------------------------------------------------------

@api_bp.route("/import", methods=["POST"])
def import_data():
    # V18: XXE — lxml with resolve_entities=True (default), no defusedxml.
    # Payload:
    #   <?xml version="1.0"?>
    #   <!DOCTYPE d [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
    #   <data><item>&xxe;</item></data>
    xml_bytes = request.data
    if not xml_bytes:
        return jsonify({"error": "send XML body"}), 400
    try:
        parser = etree.XMLParser(resolve_entities=True, no_network=False)
        tree   = etree.fromstring(xml_bytes, parser)
        items  = [el.text for el in tree.iter("item")]
        return jsonify({"imported": len(items), "items": items})
    except etree.XMLSyntaxError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# Standalone SSTI
# ---------------------------------------------------------------------------

@api_bp.route("/greet", methods=["GET"])
def greet():
    name = request.args.get("name", "World")
    # V19 (standalone vector): name is interpolated into a template string
    # and rendered by Jinja2 without sandboxing.
    # Simple detection payload: ?name={{7*7}}  → "Hello, 49!"
    # RCE payload: ?name={{ config.__class__.__init__.__globals__['os'].popen('id').read() }}
    tpl = f"<h2>Hello, {name}!</h2><p>Welcome to CorpVault.</p>"
    return render_template_string(tpl)
