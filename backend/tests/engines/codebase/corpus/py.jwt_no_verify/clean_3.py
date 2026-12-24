# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import jwt


def make(payload, key):
    return jwt.encode(payload, key, algorithm="HS256")
