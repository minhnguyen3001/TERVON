# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
from OpenSSL import SSL


def context():
    return SSL.Context(SSL.SSLv3_METHOD)
