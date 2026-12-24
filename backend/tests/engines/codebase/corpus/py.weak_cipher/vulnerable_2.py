# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
from Crypto.Cipher import AES


def encrypt(key, data):
    return AES.new(key, AES.MODE_ECB).encrypt(data)
