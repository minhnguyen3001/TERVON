# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def encryptor(key, iv):
    return Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
