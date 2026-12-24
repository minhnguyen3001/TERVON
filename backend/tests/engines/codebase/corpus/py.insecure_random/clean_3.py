# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import secrets


def reset_password_code():
    return str(secrets.randbelow(900000) + 100000)
