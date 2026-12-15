"""Pull indicators (URLs, domains, IPs, email addresses, hash, filename) out of untrusted input.

Pure stdlib, no I/O, never raises for any bytes input.

- The SHA256 of the raw bytes always comes first, then the cleaned FILENAME if one was given,
  then discovered indicators in first-appearance order, de-duplicated.
- Only the first 5 MiB of the input is scanned as text (UTF-8, errors replaced).
- Repositories, network captures and ZIP/OLE2 containers yield only SHA256 and FILENAME in
  Phase 1; their contents are handled by later engines.
- No regexes: the text is split on whitespace and delimiters, then each token is validated with
  plain functions, so runtime is linear in the input size.
- Tokens longer than 2048 characters (the DB column size) are skipped, never truncated, because
  a truncated URL means something else. Tokens with control characters are skipped.
- At most 2000 discovered indicators are kept per input (SHA256/FILENAME not counted).
- Scanning stops at the time budget and returns what was found so far.
"""

import hashlib
import ipaddress
import time
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import urlsplit

from tervon.intake.types import InputType


class IndicatorKind(StrEnum):
    """Stored in the database as text, so values are the lowercase member names."""

    URL = "url"
    DOMAIN = "domain"
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    EMAIL_ADDRESS = "email_address"
    SHA256 = "sha256"
    FILENAME = "filename"


@dataclass(frozen=True)
class Indicator:
    kind: IndicatorKind
    value: str


_SCAN_BYTES = 5 * 1024 * 1024
_MAX_VALUE_LEN = 2048
_MAX_DISCOVERED = 2000
_MAX_FILENAME_LEN = 255
_CONTAINER_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", bytes.fromhex("d0cf11e0a1b11ae1"))
_NO_TEXT_SCAN = frozenset({InputType.REPOSITORY, InputType.NETWORK_CAPTURE})

_DELIMITERS = str.maketrans({c: " " for c in "<>\"'(){}`,;|\\"})
_TRAILING = ".),;:!?'\"]>}"
_CONTROL = frozenset(chr(c) for c in (*range(0x20), 0x7F))
_LABEL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
# shortcut: static denylist instead of a public-suffix list; swap for a PSL when false positives matter  # noqa: E501
_FILE_EXTENSIONS = frozenset(
    "txt py js ts json md yml yaml html htm css xml csv log png jpg jpeg gif pdf doc docx xls "
    "xlsx zip exe dll so java c h cpp go rs sh bat ini cfg conf lock tmp bak eml pcap".split()
)


def extract_indicators(
    input_type: InputType, filename: str | None, data: bytes, time_budget_s: float = 2.0
) -> list[Indicator]:
    deadline = time.monotonic() + time_budget_s
    found = {Indicator(IndicatorKind.SHA256, hashlib.sha256(data).hexdigest()): None}
    name = _clean_filename(filename) if filename is not None else ""
    if name:
        found[Indicator(IndicatorKind.FILENAME, name)] = None
    if input_type in _NO_TEXT_SCAN or data.startswith(_CONTAINER_MAGICS):
        return list(found)

    limit = len(found) + _MAX_DISCOVERED
    text = data[:_SCAN_BYTES].decode("utf-8", errors="replace")
    for token in text.translate(_DELIMITERS).split():
        # Every token: one long IDN token costs milliseconds, so sparser checks overshoot.
        if time.monotonic() >= deadline:
            break
        if len(token) > _MAX_VALUE_LEN or not _CONTROL.isdisjoint(token):
            continue
        for indicator in _from_token(token):
            found.setdefault(indicator)
            if len(found) >= limit:
                return list(found)
    return list(found)


def _clean_filename(filename: str) -> str:
    base = filename.replace("\\", "/").rsplit("/", 1)[-1]
    return "".join(c for c in base if c not in _CONTROL)[:_MAX_FILENAME_LEN]


def _from_token(token: str) -> list[Indicator]:
    lowered = token.lower()
    starts = [i for i in (lowered.find("http://"), lowered.find("https://")) if i >= 0]
    if starts:
        return _from_url(token[min(starts) :])
    token = token.lstrip("[").rstrip(_TRAILING)
    if "://" in token:  # other schemes (ftp, ...): host only, no URL indicator
        return _from_url_host(token)
    if lowered.startswith("mailto:"):
        token = token[len("mailto:") :]
    # Scheme-less link such as evil.com/login: keep the part before any path, query or fragment.
    cut = min((i for i in map(token.find, "/?#") if i >= 0), default=len(token))
    token = token[:cut]
    if token.count("@") == 1:
        return _from_email(token)
    if "@" in token:
        return []
    host, _, port = token.rpartition(":")
    if token.count(":") == 1 and port.isascii() and port.isdigit() and len(port) <= 5:
        token = host  # drop :port; more than one colon means a bare IPv6 literal
    return _from_host(token)


def _from_url_host(url: str) -> list[Indicator]:
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return []
    return _from_host(host) if host else []


def _from_url(url: str) -> list[Indicator]:
    # Keep a closing "]" when it ends an IPv6 literal such as http://[::1]
    url = url.rstrip(_TRAILING if "[" not in url else _TRAILING.replace("]", ""))
    try:
        host = urlsplit(url).hostname  # the real host, after any user:pass@ trick
    except ValueError:
        return []
    if not host:
        return []
    return [Indicator(IndicatorKind.URL, url), *_from_host(host)]


def _from_email(token: str) -> list[Indicator]:
    local, _, domain_part = token.partition("@")
    if not (1 <= len(local) <= 64 and local.isascii() and local.isprintable()):
        return []
    if ":" in local or "/" in local:  # not valid unquoted; e.g. user:pass@host
        return []
    domain = _domain(domain_part)
    if domain is None:
        return []
    return [
        Indicator(IndicatorKind.EMAIL_ADDRESS, f"{local}@{domain}"),
        Indicator(IndicatorKind.DOMAIN, domain),
    ]


def _from_host(host: str) -> list[Indicator]:
    host = host.rstrip(".")  # evil.com. resolves to evil.com
    if not host:
        return []
    if ":" in host or host[:1].isdigit():
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            kind = IndicatorKind.IPV4 if ip.version == 4 else IndicatorKind.IPV6
            return [Indicator(kind, str(ip))]
    domain = _domain(host)
    return [Indicator(IndicatorKind.DOMAIN, domain)] if domain else []


def _domain(host: str) -> str | None:
    """Lowercased, punycode-normalised domain, or None if `host` is not a plausible domain."""
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    host = host.lower()
    labels = host.split(".")
    tld = labels[-1]
    if len(host) > 253 or len(labels) < 2 or tld in _FILE_EXTENSIONS:
        return None
    if not (tld.startswith("xn--") or (2 <= len(tld) <= 24 and tld.isalpha())):
        return None
    for label in labels:
        if not 1 <= len(label) <= 63 or label[0] == "-" or label[-1] == "-":
            return None
        if not _LABEL_CHARS.issuperset(label):
            return None
    return host
