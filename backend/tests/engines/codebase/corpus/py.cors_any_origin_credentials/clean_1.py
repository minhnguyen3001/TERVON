# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
from flask import Flask
from flask_cors import CORS


def create_app():
    app = Flask(__name__)
    CORS(app, origins=["https://app.example"], supports_credentials=True)
    return app
