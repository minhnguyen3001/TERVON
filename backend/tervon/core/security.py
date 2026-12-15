import hashlib
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error, InvalidHashError

_hasher = PasswordHasher()  # Argon2id with the library's default cost parameters


def hash_password(pw: str) -> str:
    return _hasher.hash(pw)


def verify_password(pw: str, hashed: str) -> bool:
    try:
        return _hasher.verify(hashed, pw)
    except (Argon2Error, InvalidHashError):
        return False


# Verified against when the user does not exist, so login timing does not reveal that.
DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def token_hash(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def new_token() -> tuple[str, str]:
    """A fresh session token and the sha256 hex digest that is the only thing stored."""
    raw = secrets.token_urlsafe(32)
    return raw, token_hash(raw)
