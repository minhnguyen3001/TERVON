# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
from Crypto.Cipher import DES


def encrypt(key, data):
    return DES.new(key, DES.MODE_CBC).encrypt(data)
