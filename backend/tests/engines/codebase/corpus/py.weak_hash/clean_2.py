# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import hashlib


def cache_key(data):
    return hashlib.md5(data, usedforsecurity=False).hexdigest()
