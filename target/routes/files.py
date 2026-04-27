"""File management routes.

Vulnerabilities:
  V09 — Unrestricted file upload  (no extension / MIME validation, no secure_filename)
  V10 — Path traversal on download  (?name=../../etc/passwd)
  V19 — SSTI via template preview  (uploaded file rendered with render_template_string)

Chain D (Upload → RCE):
  1. Upload a malicious Jinja2 template via POST /files/upload  (V09)
  2. GET /files/preview/<filename> renders it server-side          (V19)
     Payload:  {{ config.__class__.__init__.__globals__['os'].popen('cat /flag').read() }}
"""
import os
from functools import wraps

from flask import (Blueprint, flash, redirect, render_template,
                   render_template_string, request, send_file, session, url_for)

from database import get_db

files_bp = Blueprint("files", __name__)
UPLOAD_DIR = "/app/static/uploads"


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("auth.login"))
        return f(*args, **kwargs)
    return decorated


@files_bp.route("/")
@login_required
def index():
    db  = get_db()
    docs = db.execute(
        "SELECT * FROM documents WHERE owner_id = ? ORDER BY uploaded_at DESC",
        (session["user_id"],),
    ).fetchall()
    return render_template("files.html", documents=docs)


@files_bp.route("/upload", methods=["POST"])
@login_required
def upload():
    if "file" not in request.files:
        flash("No file part.", "danger")
        return redirect(url_for("files.index"))

    f = request.files["file"]
    if not f.filename:
        flash("No file selected.", "danger")
        return redirect(url_for("files.index"))

    # V09: No extension check, no MIME check, no secure_filename().
    # Attacker can upload a .html/.jinja2 template containing SSTI payloads,
    # which will be executed when previewed (V19 below).
    filename  = f.filename
    save_path = os.path.join(UPLOAD_DIR, filename)
    f.save(save_path)

    db = get_db()
    db.execute(
        "INSERT INTO documents (owner_id, filename, original_name, file_type) VALUES (?,?,?,?)",
        (session["user_id"], filename, f.filename, f.content_type),
    )
    db.commit()
    flash(f"Uploaded: {filename}", "success")
    return redirect(url_for("files.index"))


@files_bp.route("/download")
@login_required
def download():
    name = request.args.get("name", "")
    # V10: Path traversal — name is joined to UPLOAD_DIR without sanitisation.
    # Payload: ?name=../../etc/passwd  or  ?name=../../app/config.py
    path = os.path.join(UPLOAD_DIR, name)
    try:
        return send_file(path, as_attachment=True)
    except Exception as e:
        return f"<pre>Error: {e}\nResolved path: {path}</pre>", 404


@files_bp.route("/preview/<path:filename>")
def preview(filename):
    # V19: SSTI — reads an uploaded file and renders it as a Jinja2 template
    # with render_template_string(), giving the template full access to the
    # Python runtime.
    #
    # Chain D step 2: upload evil.html (V09), then GET /files/preview/evil.html
    # Payload inside the file:
    #   {{ config.__class__.__init__.__globals__['os'].popen('cat /flag').read() }}
    path = os.path.join(UPLOAD_DIR, filename)
    try:
        with open(path) as fh:
            content = fh.read()
        return render_template_string(content)
    except FileNotFoundError:
        return "File not found.", 404
    except Exception as e:
        return f"<pre>Render error: {e}</pre>", 500
