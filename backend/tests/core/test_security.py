import hashlib

from tervon.core.security import hash_password, new_token, token_hash, verify_password


def test_hash_and_verify_password() -> None:
    hashed = hash_password("correct horse battery")
    assert hashed.startswith("$argon2id$")
    assert len(hashed) <= 255
    assert verify_password("correct horse battery", hashed)
    assert not verify_password("wrong horse battery", hashed)


def test_verify_password_never_raises_on_bad_hash() -> None:
    assert not verify_password("x", "not-a-hash")
    assert not verify_password("x", "")


def test_new_token_is_random_and_hash_is_sha256() -> None:
    raw, digest = new_token()
    assert len(raw) >= 43  # 32 bytes urlsafe-base64
    assert digest == hashlib.sha256(raw.encode()).hexdigest() == token_hash(raw)
    assert new_token()[0] != raw
