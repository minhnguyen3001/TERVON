import hashlib
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from itertools import count

from sqlalchemy.orm import Session

from tervon.core.limits import check_and_count, hash_ip, make_challenge, verify_pow

SECRET = b"test-secret-not-real"
NOW = datetime(2026, 12, 15, 10, 30, tzinfo=UTC)
Solver = Callable[[str, int], str]


def test_valid_pow_accepted(solve_pow: Solver) -> None:
    ch = make_challenge(NOW, SECRET, difficulty_bits=8)
    assert ch.difficulty_bits == 8
    nonce = solve_pow(ch.token, 8)
    assert verify_pow(ch.token, nonce, SECRET, NOW + timedelta(minutes=4))


def test_wrong_nonce_rejected(solve_pow: Solver) -> None:
    ch = make_challenge(NOW, SECRET, difficulty_bits=12)
    good = solve_pow(ch.token, 12)

    def solves(n: int) -> bool:
        return int.from_bytes(hashlib.sha256(f"{ch.token}{n}".encode()).digest()) >> 244 == 0

    bad = next(str(n) for n in count() if not solves(n))
    assert not verify_pow(ch.token, bad, SECRET, NOW)
    # A correct nonce is useless with a forged or re-signed token.
    assert not verify_pow(ch.token, good, b"other-secret", NOW)
    assert not verify_pow(ch.token.replace(".12.", ".1."), good, SECRET, NOW)
    assert not verify_pow("garbage", good, SECRET, NOW)
    assert not verify_pow(ch.token, "x" * 1000, SECRET, NOW)


def test_expired_challenge_rejected(solve_pow: Solver) -> None:
    ch = make_challenge(NOW, SECRET, difficulty_bits=8)
    nonce = solve_pow(ch.token, 8)
    assert verify_pow(ch.token, nonce, SECRET, NOW + timedelta(minutes=5))
    assert not verify_pow(ch.token, nonce, SECRET, NOW + timedelta(minutes=5, seconds=1))
    assert not verify_pow(ch.token, nonce, SECRET, NOW - timedelta(minutes=1))


def test_default_difficulty_is_16() -> None:
    assert make_challenge(NOW, SECRET).difficulty_bits == 16


def test_hash_ip_is_keyed_daily_hmac() -> None:
    ip, day = "203.0.113.7", date(2026, 12, 15)
    h = hash_ip(ip, day, SECRET)
    assert h == hash_ip(ip, day, SECRET) and len(h) == 64
    assert h != hash_ip(ip, day, b"other-secret")
    assert h != hash_ip(ip, day + timedelta(days=1), SECRET)
    assert h != hashlib.sha256(ip.encode()).hexdigest()
    assert ip not in h


def test_rate_limit_blocks_21st_in_hour(db: Session) -> None:
    results = [check_and_count(db, "analysis:abc", 20, NOW) for _ in range(21)]
    assert results == [True] * 20 + [False]
    assert check_and_count(db, "analysis:other", 20, NOW)
    assert check_and_count(db, "analysis:abc", 20, NOW + timedelta(hours=1))


def test_malformed_tokens_rejected_without_exceptions() -> None:
    ch = make_challenge(NOW, SECRET, difficulty_bits=8)
    head, _, sig = ch.token.rpartition(".")
    bad_tokens = [
        "v1.a.b.c.é",
        f"{head}.{sig[:-1]}é",
        "é" * 600,
        "",
        ".",
        "....",
        "v1....",
        f"{ch.token}.extra",
        f"x{ch.token}",
        ch.token + "a" * 600,
        "v1.1.8.x." + "\x00" * 64,
    ]
    for token in bad_tokens:
        for nonce in ("0", "é", ""):
            assert verify_pow(token, nonce, SECRET, NOW) is False, token
