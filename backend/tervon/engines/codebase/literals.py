"""String-literal network rules: clear-text addresses written in a file's string literals.

A string literal (the node types in STRING_NODES; comments are not string nodes) is read only
from its start, after its prefix, opening quote and leading spaces:
- `net.cleartext_url`: it starts with ftp:// or telnet:// and a host that is not local;
- `net.plain_http`: it starts with http:// and a host that is not local and not a schema host
  (nor an XML parser feature name), and it is not the value of an xmlns attribute, key,
  argument or name;
- `net.private_ip`: it is a private IPv4 address (10/8, 172.16/12, 192.168/16) with an
  optional port as the whole string, or it starts with an address (any scheme) on such a host.
A host must be written out in full (it ends the string or is followed by `:`, `/`, `?` or
`#`), so addresses built from parts (`"http://" + host`, `f"http://{host}"`) never match.

Bounds, as patterns.py: a file is scanned only if its bytes hold `://`, `10.`, `172.` or
`192.`; strings over MAX_STRING bytes are skipped, not counted (a long literal is not
an address); the strings are found by one query that starts at most MAX_DEPTH levels deep (a
file with deeper code is counted as `too_deep`) and halts at the budget's deadline (counted as
`deadline`); per rule per file at most MAX_HITS hits are kept (one per line) and MAX_EXAMINED
candidates examined, the rest counted as `rule_cap`. Snippets are patterns.py's.
"""

import re

import tree_sitter

from tervon.engines.codebase.budget import Budget, SkipReason
from tervon.engines.codebase.patterns import (
    _LONG,
    MAX_DEPTH,
    MAX_EXAMINED,
    MAX_HITS,
    _snippet,
    compiled,
    deeper_than,
)
from tervon.engines.codebase.secrets import RawHit

STRING_NODES: dict[str, frozenset[str]] = {
    "python": frozenset({"string"}),
    "javascript": frozenset({"string", "template_string"}),
    "typescript": frozenset({"string", "template_string"}),
    "java": frozenset({"string_literal"}),
    "c": frozenset({"string_literal"}),
    "cpp": frozenset({"string_literal", "raw_string_literal"}),
    "go": frozenset({"interpreted_string_literal", "raw_string_literal"}),
    "php": frozenset({"string", "encapsed_string"}),
    "ruby": frozenset({"string"}),
    "rust": frozenset({"string_literal", "raw_string_literal"}),
}
MAX_STRING = 2048  # bytes of a literal, quotes included

_RULES = ("net.cleartext_url", "net.plain_http", "net.private_ip")
_SCHEME_RULE = {b"ftp": 0, b"telnet": 0, b"http": 1}
_HINTS = (b"://", b"10.", b"172.", b"192.")  # file prefilter (`in` is much faster than a regex)
_IPV4 = rb"(?:\d{1,3}\.){3}\d{1,3}"
# One match per string: its prefix (r, b, f, u8, L, R...), opening quote (C++ raw: R"delim(,
# Rust raw: r#") and spaces, then either an address with a host written out in full (followed
# by `:`, `/`, `?`, `#`, a quote, a backslash, a space or the end) or a whole-string IPv4
# address and port.
_START = re.compile(
    rb'[A-Za-z0-9]*?(?:R"[^(\s"\\]{0,16}\(|"""|\'\'\'|["\'`]|#{1,8}")\s*(?:'
    rb"([A-Za-z][A-Za-z0-9+.-]*)://(?:[^\s/?#@\"'`]*@)?(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_.-]+)"
    rb"(?=[:/?#\"'`)\\\s]|\Z)"
    rb"|(" + _IPV4 + rb")(?::\d{1,5})?(?:[\"'`]{1,3}#{0,8}|\)[^\"\s]{0,16}\")\Z)"
)
_IS_IPV4 = re.compile(_IPV4)
_LOCAL_HOSTS = {b"[::1]", b"0.0.0.0", b"localhost"}
_LOCAL_TLDS = {b"test", b"local", b"example", b"invalid", b"localhost"}
_EXAMPLE = (b"example.com", b"example.org", b"example.net")
_EXAMPLE_SUBDOMAINS = tuple(b"." + d for d in _EXAMPLE)
# xml.org and apache.org/xml/ name XML parser features (setFeature), not addresses to fetch.
_SCHEMA_HOSTS = {b"www.w3.org", b"purl.org", b"xmlns.com", b"ns.adobe.com", b"xml.org"}


def _octets(host: bytes) -> tuple[int, ...] | None:
    if not _IS_IPV4.fullmatch(host):
        return None
    octets = tuple(int(o) for o in host.split(b"."))
    return octets if max(octets) <= 255 else None


def _local(host: bytes) -> bool:
    if host in _LOCAL_HOSTS or host.rpartition(b".")[2] in _LOCAL_TLDS or host in _EXAMPLE:
        return True
    if host.endswith(_EXAMPLE_SUBDOMAINS):
        return True
    octets = _octets(host)
    return octets is not None and octets[0] == 127


def _private(host: bytes) -> bool:
    o = _octets(host)
    return o is not None and (
        o[0] == 10 or (o[0] == 172 and 16 <= o[1] <= 31) or (o[0] == 192 and o[1] == 168)
    )


def _xmlns(node: tree_sitter.Node, source: bytes) -> bool:
    """The string follows `xmlns` or `xmlns:x` (an attribute, key, argument or name)."""
    before = node.prev_named_sibling
    if before is None or before.end_byte - before.start_byte > 64:
        return False
    name = source[before.start_byte : before.end_byte].strip(b"\"'`")
    return name == b"xmlns" or name.startswith(b"xmlns:")


def _fires(r: int, host: bytes, m: re.Match[bytes], node: tree_sitter.Node, source: bytes) -> bool:
    if r == 2:
        return _private(host)
    if _local(host):
        return False
    if r == 0:
        return True
    schema = host in _SCHEMA_HOSTS or host.startswith(b"schemas.")
    schema |= host == b"apache.org" and source.startswith(b"/xml/", m.end(2))
    return not (schema or _xmlns(node, source))


def _strings(
    language: str, root: tree_sitter.Node, budget: Budget
) -> list[tree_sitter.Node] | None:
    """The file's string literals in source order, or None when the deadline halted the query
    (counted)."""
    if budget.expired():
        budget.skip(SkipReason.DEADLINE)
        return None
    halted = False

    def progress(_state: object) -> bool:
        nonlocal halted
        halted = halted or budget.expired()
        return halted

    query = "[" + " ".join(f"({t})" for t in sorted(STRING_NODES[language])) + "] @s"
    cursor = tree_sitter.QueryCursor(compiled(language, query))
    cursor.set_max_start_depth(MAX_DEPTH)
    nodes = cursor.captures(root, progress_callback=progress).get("s", [])
    if halted:
        budget.skip(SkipReason.DEADLINE)
        return None
    return sorted(nodes, key=lambda n: n.start_byte)


def scan_literals(
    language: str, tree: tree_sitter.Tree, source: bytes, budget: Budget
) -> list[RawHit]:
    """Hits in line order (one per rule per line)."""
    if language not in STRING_NODES or not any(hint in source for hint in _HINTS):
        return []
    root = tree.root_node
    strings = _strings(language, root, budget)
    if strings is None:
        return []
    if deeper_than(root, MAX_DEPTH):
        budget.skip(SkipReason.TOO_DEEP)
    lines: list[set[int]] = [set() for _ in _RULES]
    examined = [0] * len(_RULES)
    capped = 0  # matches never examined, counted once at the end
    snippets: dict[int, str] = {}  # the rules often fire on the same string or line
    found: list[RawHit] = []
    for node in strings:
        if budget.expired():
            budget.skip(SkipReason.DEADLINE)
            break
        start, end = node.start_byte, node.end_byte
        if end - start > MAX_STRING or not (m := _START.match(source, start, end)):
            continue
        host = (m[2] or m[3]).lower().rstrip(b".")
        url_rule = _SCHEME_RULE.get(m[1].lower()) if m[1] else None
        for r in (url_rule, 2 if _IS_IPV4.fullmatch(host) else None):
            if r is None:
                continue
            if len(lines[r]) == MAX_HITS or examined[r] == MAX_EXAMINED:
                capped += 1
                continue
            examined[r] += 1
            line = node.start_point.row + 1
            if line not in lines[r] and _fires(r, host, m, node, source):
                lines[r].add(line)
                # A hit far into its line is shown from the hit, else from the line's start.
                key = start if start - source.rfind(b"\n", 0, start) - 1 > _LONG else -line
                if key not in snippets:
                    snippets[key] = _snippet(source, start)
                found.append(RawHit(_RULES[r], line, snippets[key]))
    if capped:
        budget.skip(SkipReason.RULE_CAP, capped)
    return sorted(found, key=lambda h: h.line)
