# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
from jose import jwt


def claims(token, key):
    return jwt.decode(token, key, options={"verify_signature": False})
