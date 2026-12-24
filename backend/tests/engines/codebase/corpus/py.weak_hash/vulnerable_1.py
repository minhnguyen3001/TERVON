# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import hashlib


def store_password(password):
    return hashlib.md5(password.encode()).hexdigest()
