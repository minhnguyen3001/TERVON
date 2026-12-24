# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import hashlib


def token_for(secret, salt):
    return hashlib.sha1(secret + salt).hexdigest()
