# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
from hashlib import sha1


def sign(data):
    return sha1(data).digest()
