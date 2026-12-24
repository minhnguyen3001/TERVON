# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import jwt


def claims(token):
    return jwt.decode(token, options={"verify_signature": False})
