# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import jwt


def claims(token, key):
    return jwt.decode(token, key, algorithms=["RS256"], options={"verify_aud": False})
