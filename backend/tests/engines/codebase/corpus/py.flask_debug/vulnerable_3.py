# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
from flask import Flask
from flask_socketio import SocketIO

app = Flask(__name__)
socketio = SocketIO(app)


def main():
    socketio.run(app, debug=True)
