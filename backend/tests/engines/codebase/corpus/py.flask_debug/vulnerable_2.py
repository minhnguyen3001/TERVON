# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
from flask import Flask

app = Flask(__name__)


def main():
    app.run(host="0.0.0.0", port=5000, debug=True)
