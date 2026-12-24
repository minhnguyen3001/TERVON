# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import os

from flask import Flask

app = Flask(__name__)


def main():
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
