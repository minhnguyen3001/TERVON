"""Pull indicators (URLs, domains, IPs, email addresses, hash, filename) out of untrusted input.

No I/O (besides the suffix list `domains` reads at import), never raises for any bytes input.

- The SHA256 of the raw bytes always comes first, then the cleaned FILENAME if one was given,
  then discovered indicators in first-appearance order, de-duplicated.
- Only the first 5 MiB of the input is scanned as text: UTF-16 when it starts with a BOM or when
  every other byte of its start is NUL (UTF-16 without a BOM), otherwise UTF-8; errors replaced.
  A NUL ends a token, so NUL-padded fields are still read.
- Defanged forms are refanged first: hxxp/hxxps, [.], (.), [:] and [at].
- Every http(s):// start in a token is a URL. A URL embedded in another one's path or query keeps
  the outer URL whole; a URL glued onto another's host cuts that host where it starts.
- Domains are IDNA 2008 with the UTS 46 mapping (see `domains.to_ascii`).
- Repositories, network captures and ZIP/OLE2 containers yield only SHA256 and FILENAME in
  Phase 1; their contents are handled by later engines.
- No regexes: the text is split on whitespace and delimiters, then each token is validated with
  plain functions, so runtime is linear in the input size.
- Tokens longer than 2048 characters (the DB column size) are skipped, never truncated, because
  a truncated URL means something else. Tokens with control characters are skipped.
- At most 2000 discovered indicators are kept per input (SHA256/FILENAME not counted).
- Scanning stops at the time budget and returns what was found so far.
"""

import codecs
import hashlib
import ipaddress
import time
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import urlsplit

from tervon.intake.domains import to_ascii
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
    PACKAGE = "package"  # ecosystem:name@version, from the codebase engine (manifests.py)


@dataclass(frozen=True)
class Indicator:
    kind: IndicatorKind
    value: str


SCAN_BYTES = 5 * 1024 * 1024
_MAX_VALUE_LEN = 2048
_MAX_DISCOVERED = 2000
_MAX_FILENAME_LEN = 255
_CONTAINER_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", bytes.fromhex("d0cf11e0a1b11ae1"))
_NO_TEXT_SCAN = frozenset({InputType.REPOSITORY, InputType.NETWORK_CAPTURE})

_DELIMITERS = str.maketrans({c: " " for c in "<>\"'(){}`,;|\\\x00"})
_REFANG = (
    ("hxxp", "http"), ("HXXP", "HTTP"), ("hXXp", "http"),
    ("[.]", "."), ("(.)", "."), ("[:]", ":"), ("[at]", "@"), ("[AT]", "@"),
)  # fmt: skip
_UTF16_BOMS = (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
_SCHEMES = ("http://", "https://")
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
    text = decode_text(data[:SCAN_BYTES])
    for old, new in _REFANG:
        text = text.replace(old, new)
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


def decode_text(head: bytes) -> str:
    if head.startswith(_UTF16_BOMS):
        return head.decode("utf-16", errors="replace")
    sample = head[:4096]
    half = len(sample) // 2
    pairs = (("utf-16-le", sample[1::2], sample[0::2]), ("utf-16-be", sample[0::2], sample[1::2]))
    for codec, nuls, other in pairs:
        # shortcut: one guess for the whole input; a binary holding UTF-16 strings stays UTF-8,
        # add a `strings -el` style second pass if those matter
        if half >= 4 and nuls.count(0) >= 0.9 * half and other.count(0) <= 0.1 * half:
            return head.decode(codec, errors="replace")
    return head.decode("utf-8", errors="replace")


def _clean_filename(filename: str) -> str:
    base = filename.replace("\\", "/").rsplit("/", 1)[-1]
    return "".join(c for c in base if c not in _CONTROL)[:_MAX_FILENAME_LEN]


def _from_token(token: str) -> list[Indicator]:
    lowered = token.lower()
    starts = [i for i in range(len(lowered)) if lowered.startswith(_SCHEMES, i)]
    if starts:
        found: list[Indicator] = []
        for start, nxt in zip(starts, [*starts[1:], len(token)], strict=True):
            authority = lowered.index("//", start) + 2
            ends = (i for c in "/?#" if (i := lowered.find(c, authority)) >= 0)
            glued = nxt < min(ends, default=len(token))  # next URL starts inside this one's host
            found += _from_url(token[start : nxt if glued else len(token)])
        return found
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
    elif token.count(":") > 1 and not _plausible_bare_ipv6(token):
        return []
    return _from_host(token)


def _plausible_bare_ipv6(token: str) -> bool:
    # Text like Foo::Bar, "::" or a::b parses as IPv6; a real address outside a URL has 3+ groups.
    return "%" not in token and sum(1 for group in token.split(":") if group) >= 3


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
        ascii_host = to_ascii(host)
        if ascii_host is None:
            return None
        host = ascii_host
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
