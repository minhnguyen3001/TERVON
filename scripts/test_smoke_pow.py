import hashlib

from smoke_test import solve_pow

# Produced by the backend verifier (tervon.core.limits.verify_pow, secret
# "known-answer-test-secret"); the dashboard's api.test.ts uses the same vector.
TOKEN = (
    "v1.1765843200.16.AAAAAAAAAAAAAAAA."
    "70260749838877666e7889389d1a10b8ac66033212e67d562212bb51a0b2748c"
)


def test_first_nonce_matches_backend_vector() -> None:
    assert solve_pow(TOKEN, 16) == "9521"


def test_nonce_has_leading_zero_bits() -> None:
    nonce = solve_pow("v1.0.12.x.sig", 12)
    digest = hashlib.sha256(f"v1.0.12.x.sig{nonce}".encode()).digest()
    assert digest[0] == 0 and digest[1] >> 4 == 0
