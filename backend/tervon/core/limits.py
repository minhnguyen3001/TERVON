"""Proof-of-work challenges, keyed visitor IP hashes and fixed-window rate limits."""

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import date, datetime, timedelta

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from tervon.db.models import RateLimit

CHALLENGE_TTL = timedelta(minutes=5)
WINDOW = timedelta(hours=1)
_MAX_NONCE_LEN = 64
_MAX_TOKEN_LEN = 512


@dataclass(frozen=True)
class Challenge:
    token: str
    difficulty_bits: int


def _sign(payload: str, secret: bytes) -> str:
    return hmac.new(secret, payload.encode(), hashlib.sha256).hexdigest()


def make_challenge(now: datetime, secret: bytes, difficulty_bits: int = 16) -> Challenge:
    """A stateless, signed challenge: `v1.<issued unix ts>.<bits>.<random>.<hmac>`."""
    payload = f"v1.{int(now.timestamp())}.{difficulty_bits}.{secrets.token_urlsafe(12)}"
    return Challenge(f"{payload}.{_sign(payload, secret)}", difficulty_bits)


def verify_pow(token: str, nonce: str, secret: bytes, now: datetime) -> bool:
    """True if `token` is ours, at most 5 minutes old, and sha256(token+nonce) has
    `difficulty_bits` leading zero bits. Replay protection is the caller's job."""
    # Untrusted input: bound and ASCII-check before anything else (compare_digest on
    # non-ASCII str raises TypeError).
    if len(token) > _MAX_TOKEN_LEN or len(nonce) > _MAX_NONCE_LEN:
        return False
    if not (token.isascii() and nonce.isascii()):
        return False
    payload, _, sig = token.rpartition(".")
    parts = payload.split(".")
    if len(parts) != 4 or parts[0] != "v1":
        return False
    if not hmac.compare_digest(sig.encode(), _sign(payload, secret).encode()):
        return False
    issued, bits = int(parts[1]), int(parts[2])  # signed by us, so well-formed
    if not 0 <= now.timestamp() - issued <= CHALLENGE_TTL.total_seconds():
        return False
    digest = hashlib.sha256(f"{token}{nonce}".encode()).digest()
    return int.from_bytes(digest) >> (256 - bits) == 0


def hash_ip(ip: str, day: date, secret: bytes) -> str:
    """Keyed, daily-rotating visitor id; without the secret the IP cannot be brute-forced."""
    return _sign(f"{day.isoformat()}|{ip}", secret)


def window_start(now: datetime) -> datetime:
    return now.replace(minute=0, second=0, microsecond=0)


def check_and_count(session: Session, key_hash: str, limit: int, now: datetime) -> bool:
    """Count one hit for `key_hash` in the current hour; False once over `limit`.
    Atomic upsert; the caller commits (commit even when the request then fails)."""
    stmt = (
        insert(RateLimit)
        .values(key_hash=key_hash, window_start=window_start(now), count=1)
        .on_conflict_do_update(
            index_elements=["key_hash", "window_start"],
            set_={"count": RateLimit.count + 1},
        )
        .returning(RateLimit.count)
    )
    count: int = session.execute(stmt).scalar_one()
    return count <= limit


def claim_challenge(session: Session, token: str, now: datetime) -> bool:
    """One-shot use of a verified challenge token. Reuses the rate_limit table: a
    `pow:` key with limit 1, bucketed by the token's own issue hour so a replay
    across an hour boundary still collides. Purge drops these rows after 2 hours."""
    issued = datetime.fromtimestamp(int(token.split(".")[1]), now.tzinfo)
    key = "pow:" + hashlib.sha256(token.encode()).hexdigest()
    return check_and_count(session, key, 1, issued)
