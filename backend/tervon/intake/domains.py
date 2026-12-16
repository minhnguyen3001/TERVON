"""Host normalisation and the registered domain (eTLD+1), offline.

Suffixes come from a committed snapshot of the Public Suffix List (`public_suffix_list.dat` next
to this file, MPL-2.0, its licence notice is the file's header), taken from
github.com/publicsuffix/list at commit c65e8b3e1e823bd6027a6532769b51d05e6c107e (2026-12-01).
Both the ICANN and the PRIVATE sections are used, so `x.github.io` is its own registered domain.
Read once at import: no network, no database, so it works inside the isolated engine child.
"""

import ipaddress
from pathlib import Path

import idna


def to_ascii(host: str) -> str | None:
    """Lowercase A-label form of `host`, or None if it is not a valid IDNA 2008 name.

    IDNA 2008 (RFC 5891) after the UTS 46 mapping, non-transitional (what current browsers do):
    case folding, NFC, full-width and ideographic dots become ".", `ß` and `ς` are kept (not mapped
    to `ss`/`σ` as IDNA 2003 did), ZWJ/ZWNJ are allowed only in their CONTEXTJ positions, and
    symbols such as emoji or `_` are rejected. Existing `xn--` labels are validated as well.
    """
    try:
        return idna.encode(host, uts46=True, transitional=False).decode("ascii")
    except (idna.IDNAError, UnicodeError, ValueError):
        return None


def _load() -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    rules: set[str] = set()
    wildcards: set[str] = set()  # "*.ck" is stored as "ck"
    exceptions: set[str] = set()  # "!www.ck" is stored as "www.ck"
    text = (Path(__file__).parent / "public_suffix_list.dat").read_text(encoding="utf-8")
    for line in text.splitlines():
        rule = line.split(maxsplit=1)[0] if line.strip() else ""
        if not rule or rule.startswith("//"):
            continue
        target = rules
        if rule.startswith("!"):
            target, rule = exceptions, rule[1:]
        elif rule.startswith("*."):
            target, rule = wildcards, rule[2:]
        ascii_rule = rule if rule.isascii() else to_ascii(rule)  # the list is lowercase already
        if ascii_rule is not None:
            target.add(ascii_rule)
    return frozenset(rules), frozenset(wildcards), frozenset(exceptions)


_RULES, _WILDCARDS, _EXCEPTIONS = _load()


def _suffix_labels(labels: list[str]) -> int:
    """Number of labels in the public suffix, by the PSL algorithm (longest match, "!" wins)."""
    for i in range(len(labels)):  # longest candidate first
        candidate = ".".join(labels[i:])
        if candidate in _EXCEPTIONS:
            return len(labels) - i - 1
        if candidate in _RULES or (i + 1 < len(labels) and ".".join(labels[i + 1 :]) in _WILDCARDS):
            return len(labels) - i
    return 1  # the default rule "*"


def registered_domain(host: str) -> str | None:
    """The registrable domain of `host` (`a.b.co.uk` -> `b.co.uk`), lowercase A-labels.

    None for IP addresses, bare public suffixes (`com`, `co.uk`) and invalid names.
    A trailing dot (the absolute form of the same name) is ignored.
    """
    host = host.removeprefix("[").removesuffix("]").rstrip(".")
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    ascii_host = to_ascii(host) if host else None
    if ascii_host is None:
        return None
    labels = ascii_host.split(".")
    if labels[-1].isdigit():  # a numeric last label means an IPv4 form, never a name
        return None
    suffix = _suffix_labels(labels)
    return ".".join(labels[-suffix - 1 :]) if suffix < len(labels) else None
