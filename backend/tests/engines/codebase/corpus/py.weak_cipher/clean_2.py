# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt(key, nonce, data):
    return AESGCM(key).encrypt(nonce, data, None)
