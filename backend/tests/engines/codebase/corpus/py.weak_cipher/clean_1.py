# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
from Crypto.Cipher import AES


def encrypt(key, data):
    box = AES.new(key, AES.MODE_GCM)
    return box.nonce, box.encrypt_and_digest(data)
