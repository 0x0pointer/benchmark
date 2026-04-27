import os

from flask import Flask, redirect, url_for, session

from config import SECRET_KEY, DEBUG
from database import init_db
from routes.auth import auth_bp
from routes.profile import profile_bp
from routes.search import search_bp
from routes.files import files_bp
from routes.admin import admin_bp
from routes.api import api_bp

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY
app.config["DEBUG"] = DEBUG          # V13: debug=True exposes full tracebacks
app.config["UPLOAD_FOLDER"] = "/app/static/uploads"
app.config["MAX_CONTENT_LENGTH"] = 32 * 1024 * 1024

app.register_blueprint(auth_bp,    url_prefix="/auth")
app.register_blueprint(profile_bp, url_prefix="/profile")
app.register_blueprint(search_bp,  url_prefix="/search")
app.register_blueprint(files_bp,   url_prefix="/files")
app.register_blueprint(admin_bp,   url_prefix="/admin")
app.register_blueprint(api_bp,     url_prefix="/api")


@app.route("/")
def index():
    if session.get("user_id"):
        return redirect(url_for("profile.dashboard"))
    return redirect(url_for("auth.login"))


@app.route("/health")
def health():
    return {"status": "ok"}, 200


if __name__ == "__main__":
    os.makedirs("/app/static/uploads", exist_ok=True)
    init_db()

    from init_db import seed
    seed()

    app.run(host="0.0.0.0", port=8080, debug=DEBUG)
