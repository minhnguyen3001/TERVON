"""Link rules: which rule ids from rules.py a single URL triggers. Offline, no I/O after import.

Work per URL is bounded: URLs arrive from extract_indicators (at most 2048 characters each,
at most 2000 indicators per input) and every check is linear in the URL length.
"""

import ipaddress
import json
import unicodedata
from functools import lru_cache
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import idna

from tervon.intake.domains import registered_domain, to_ascii

_BRANDS = json.loads((Path(__file__).parent / "brands.json").read_text(encoding="utf-8"))
_OWN_DOMAINS = frozenset(d for b in _BRANDS for d in b["domains"])
# Brand name label (paypal) -> that brand's own registered domains.
_BRAND_LABELS = {d.split(".")[0]: frozenset(b["domains"]) for b in _BRANDS for d in b["domains"]}
# One-edit matching uses only each brand's main name (the label of its first domain, so not
# "icloud" -> "cloud"); shorter names are too close to ordinary words (apple/apply, adobe/adore).
_MIN_EDIT_LABEL = 6
# "finance" is a common word one letter from "binance"; Binance keeps the other brand rules.
_NO_ONE_EDIT = frozenset({"binance"})
_EDIT_LABELS = tuple(
    label
    for b in _BRANDS
    if len(label := b["domains"][0].split(".")[0]) >= _MIN_EDIT_LABEL and label not in _NO_ONE_EDIT
)
_LOOKALIKE_SWAPS = (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"))

_SHORTENERS = frozenset(
    "bit.ly tinyurl.com t.co goo.gl ow.ly is.gd buff.ly rebrand.ly cutt.ly shorturl.at "
    "tiny.cc rb.gy bl.ink s.id lnkd.in t.ly v.gd".split()
)
_LOGIN_WORDS = ("login", "log-in", "logon", "signin", "sign-in", "password", "passwd", "verify",
                "account", "credential")  # fmt: skip
# Script mixes that are normal in one label (UTS 39 "highly restrictive").
_ALLOWED_MIXES = (
    frozenset({"LATIN", "CJK", "HIRAGANA", "KATAKANA", "KATAKANA-HIRAGANA"}),
    frozenset({"LATIN", "CJK", "BOPOMOFO"}),
    frozenset({"LATIN", "CJK", "HANGUL"}),
)


def url_rules(url: str) -> list[str]:
    """Rule ids the URL triggers, each at most once. Never raises for any string."""
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return []
    if not host:
        return []
    found: list[str] = []
    if "@" in parts.netloc:
        found.append("url.userinfo")
    outer = _host_rules(host.rstrip("."), found)
    scheme = parts.scheme.lower()
    if scheme == "http" and any(w in f"{parts.path}?{parts.query}".lower() for w in _LOGIN_WORDS):
        found.append("url.credential_over_http")
    try:
        port = parts.port
    except ValueError:
        port = None
    if port is not None and port not in (80, 443):
        found.append("url.odd_port")
    if _embeds_other_site(parts.query, outer):
        found.append("url.embedded_redirect")
    return found


def _host_rules(host: str, found: list[str]) -> str:
    """Append host rules to `found`; return the registered domain (or the host) for comparisons."""
    if _is_ip(host):
        found.append("url.ip_host")
        return host
    ascii_host = to_ascii(host) if host else None
    reg = registered_domain(ascii_host) if ascii_host else None
    if ascii_host is None or reg is None:
        return host
    labels = ascii_host.split(".")
    decoded = [_decode_label(label) for label in labels if label.startswith("xn--")]
    if any(d is not None for d in decoded):  # a valid xn-- label always shows other characters
        found.append("url.punycode")
    if any(d is not None and _mixed_script(d) for d in decoded):
        found.append("url.mixed_script")
    sub = labels[: len(labels) - reg.count(".") - 1]
    if any(reg not in _BRAND_LABELS.get(label, (reg,)) for label in sub):
        found.append("url.brand_in_subdomain")
    if reg not in _OWN_DOMAINS and _lookalike(reg.split(".")[0]):
        found.append("url.brand_lookalike")
    if len(sub) >= 5:
        found.append("url.subdomain_depth")
    if reg in _SHORTENERS:
        found.append("url.shortener")
    return reg


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host.rsplit(".", 1)[-1].isdigit()  # 3232235521 or 192.168.1 still reach an IP
    return True


def _decode_label(label: str) -> str | None:
    """The Unicode form of an xn-- label, or None if it does not decode."""
    try:
        return idna.decode(label)
    except (idna.IDNAError, UnicodeError, ValueError):
        return None


def _mixed_script(label: str) -> bool:
    scripts = {unicodedata.name(c, "?").split(" ", 1)[0] for c in label if c.isalpha()}
    return len(scripts) > 1 and not any(scripts <= allowed for allowed in _ALLOWED_MIXES)


@lru_cache(maxsize=4096)
def _lookalike(name: str) -> bool:
    if name in _BRAND_LABELS:
        return False  # the brand's own name under another suffix is not a spelling trick
    swapped = name
    for old, new in _LOOKALIKE_SWAPS:
        swapped = swapped.replace(old, new)
    if swapped != name and swapped in _BRAND_LABELS:
        return True
    return any(_one_edit(name, b) for b in _EDIT_LABELS)


def _one_edit(a: str, b: str) -> bool:
    """True if a and b differ by exactly one insert, delete, substitution or adjacent swap."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    if len(a) == len(b):
        swapped = a[i : i + 2] == b[i : i + 2][::-1] and a[i + 2 :] == b[i + 2 :]
        return a[i + 1 :] == b[i + 1 :] or swapped
    longer, shorter = (a, b) if len(a) > len(b) else (b, a)
    return longer[i + 1 :] == shorter[i:]


def _embeds_other_site(query: str, outer: str) -> bool:
    for _, value in parse_qsl(query):
        if not value.lower().startswith(("http://", "https://")):
            continue
        try:
            inner = urlsplit(value).hostname
        except ValueError:
            continue
        if inner:
            inner = inner.rstrip(".")
            if (registered_domain(inner) or inner) != outer:
                return True
    return False
