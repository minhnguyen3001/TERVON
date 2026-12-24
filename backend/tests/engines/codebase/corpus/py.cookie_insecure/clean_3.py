# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
from flask import Flask


def create_app():
    app = Flask(__name__)
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
    return app
