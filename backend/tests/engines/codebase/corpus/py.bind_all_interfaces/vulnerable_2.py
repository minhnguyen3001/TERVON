# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import socket


def serve(port):
    s = socket.socket(socket.AF_INET6)
    s.bind(("::", port))
    return s
