# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import hashlib
import hmac


def sign(key, message):
    return hmac.new(key, message, hashlib.sha256).hexdigest()
