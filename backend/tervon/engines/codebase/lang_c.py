"""C and C++ pattern rules (rule text lives in rules.py). .c and .h files use the C grammar,
.cpp/.cc/.cxx/.hpp/.hh/.hxx files and a .h file next to a .cpp, .cc or .hpp file the C++ one
(files.py decides).

A function is matched by its name as written in the call: `gets(...)`, and in C++ also
`std::gets(...)` and `::gets(...)`; a function of your own with the same name counts, members
(`s.system(c)`) and other namespaces do not. A "written-out" argument is a string literal,
literals joined side by side (also with a macro between them, `"%" PRIu64 "\\n"`) or NULL.
NOT detected: macros are not expanded (`#define COPY strcpy`), calls through a pointer or in
parentheses (`(gets)(b)`), escapes in a scanf format (`"%\\x73"`) and, in C++, a scanf format
joined with a macro (`"%" SCNd64`, which the C++ grammar reads as a syntax error), a format or
command held in a variable or built on an earlier line, functions not listed (vprintf,
snprintf's format, dprintf, the wide-character and v* scanf forms, the exec family).
Known false positives: strcpy, strcat, stpcpy, wcscpy, sprintf, vsprintf, gets, tmpnam,
tempnam and mktemp are reported on every call, whatever the sizes; a translated format
(`printf(gettext("x"))`) counts as not written out; code in every preprocessor branch is read,
also under `#if 0`.
Network, TLS, cipher and hash rules: SSL_VERIFY_NONE is reported only in a file that also
connects as a client (SSL_connect, a *_client_method or SSL_set_connect_state), since it is
the usual server setting; a client whose connect call is in another file is missed. NOT
detected: random numbers used as secrets, SQL built from strings, deserialising untrusted
data (no C rule for these), ciphers chosen by name (`EVP_get_cipherbyname`). Known false positives:
INADDR_ANY and in6addr_any are reported wherever they are used, not only in bind().
"""

import re
from collections.abc import Callable
from functools import partial

import tree_sitter

from tervon.engines.codebase.budget import Budget
from tervon.engines.codebase.patterns import Node, PatternRule, Resolve, run_rules
from tervon.engines.codebase.secrets import RawHit

_STRINGS = {"string_literal", "concatenated_string", "raw_string_literal"}
_WRITTEN_OUT = _STRINGS | {"null"}
# One conversion: %% (a percent sign) or %[*][width][m][length]<letter or [>. A %s or %[ with
# no *, width or m (which allocates) writes as much as the input holds.
_CONVERSION = re.compile(rb"%(?:%|(\*?)(\d*)(m?)(?:hh|ll|[hljztLq])?([A-Za-z\[]))")


def _calls(names: str, language: str) -> str:
    """Calls to `names` as written; in C++ also `std::name` and `::name`."""
    quoted = " ".join(f'"{n}"' for n in names.split())
    forms = ["(identifier) @name"]
    if language == "cpp":
        forms += [
            "(qualified_identifier !scope name: (identifier) @name)",
            "(qualified_identifier scope: (namespace_identifier) @ns name: (identifier) @name"
            ' (#eq? @ns "std"))',
        ]
    return "\n".join(
        f"(call_expression function: {form} (#any-of? @name {quoted})) @hit" for form in forms
    )


def _name(hit: Node, source: bytes) -> bytes:
    function = hit.child_by_field_name("function")
    if function is not None and function.type == "qualified_identifier":
        function = function.child_by_field_name("name")
    return b"" if function is None else source[function.start_byte : function.end_byte]


def _argument(hit: Node, position: int) -> Node | None:
    """The call's argument at `position` (0-based), comments skipped, in one cursor walk.
    tree-sitter-cpp reads `"a" MACRO` as an ERROR node holding the string, then the rest: the
    ERROR node stands for that argument."""
    args = hit.child_by_field_name("arguments")
    cursor = args.walk() if args is not None else None
    more = cursor is not None and cursor.goto_first_child()
    seen = 0
    while more and cursor is not None:
        node = cursor.node
        if node is not None and node.is_named and node.type != "comment":
            if seen == position:
                return node
            seen += 1
        more = cursor.goto_next_sibling()
    return None


def _written_out(node: Node | None) -> bool:
    if node is None or node.type in _WRITTEN_OUT:
        return True
    first = node.named_child(0) if node.type == "ERROR" else None
    return first is not None and first.type == "string_literal"


def _not_reported(at: dict[bytes, int], hit: Node, source: bytes, _resolve: Resolve) -> bool:
    """Kept only when the command or format argument is not written out (a missing one is
    nothing to report)."""
    return _written_out(_argument(hit, at[_name(hit, source)]))


def _text(node: Node, source: bytes) -> bytes:
    """A string literal's contents, or its literal parts' contents joined (macros left out)."""
    parts = [node] if node.type == "string_literal" else node.named_children
    out = []
    for part in parts:
        if part.type == "string_literal":
            raw = source[part.start_byte : part.end_byte]
            out.append(raw[raw.find(b'"') + 1 : -1])
    return b"".join(out)


def _bounded_scanf(at: dict[bytes, int], hit: Node, source: bytes, _resolve: Resolve) -> bool:
    """Kept only when the format is written out and has a %s or %[ with no width."""
    fmt = _argument(hit, at[_name(hit, source)])
    if fmt is None or fmt.type not in _STRINGS - {"raw_string_literal"}:
        return True
    return not any(
        not star and not width and not alloc and conv in (b"s", b"[")
        for star, width, alloc, conv in (
            m.groups() for m in _CONVERSION.finditer(_text(fmt, source))
        )
    )


_FORMAT_AT = {b"printf": 0, b"fprintf": 1, b"syslog": 1}
_COMMAND_AT = {b"system": 0, b"popen": 0}
_SCANF_AT = {b"scanf": 0, b"fscanf": 1, b"sscanf": 1}


def _rule(
    rule_id: str,
    names: str,
    language: str,
    exempt: Callable[[Node, bytes, Resolve], bool] | None = None,
) -> PatternRule:
    query = _calls(names, language)
    return PatternRule(rule_id, language, query, exempt=exempt, words=tuple(names.split()))


_OLD_METHODS: str = " ".join(
    f"{v}_{side}method"
    for v in ("SSLv2", "SSLv3", "TLSv1", "TLSv1_1")
    for side in ("", "client_", "server_")
)
_MIN_PROTO = (
    "(call_expression function: (identifier) @name arguments: (argument_list . (_) . (identifier)"
    ' @v .) (#any-of? @name "SSL_CTX_set_min_proto_version" "SSL_set_min_proto_version")'
    ' (#any-of? @v "SSL3_VERSION" "TLS1_VERSION" "TLS1_1_VERSION")) @hit'
)
_WEAK_CIPHER = (
    "(call_expression function: (identifier) @name (#match? @name"
    ' "^(EVP_(des|rc4|rc2|bf|cast5|idea|seed)(_[a-z0-9_]*)?|EVP_[a-z0-9_]+_ecb'
    '|DES_[A-Za-z0-9_]+|RC4|RC4_set_key|BF_[a-z0-9_]+)$")) @hit'
)
_CIPHER_WORDS = tuple("EVP_des EVP_rc EVP_bf EVP_cast5 EVP_idea EVP_seed _ecb DES_ RC4 BF_".split())
_SECOND = "(call_expression function: (identifier) @name arguments: (argument_list . (_) ."
_TLS_VERIFY = "\n".join(
    (
        f"{_SECOND} (identifier) @v) (#any-of? @name"
        ' "SSL_CTX_set_verify" "SSL_set_verify") (#eq? @v "SSL_VERIFY_NONE")) @hit',
        f"{_SECOND} (identifier) @o . (number_literal) @z .)"
        ' (#eq? @name "curl_easy_setopt") (#any-of? @o'
        ' "CURLOPT_SSL_VERIFYPEER" "CURLOPT_SSL_VERIFYHOST" "CURLOPT_PROXY_SSL_VERIFYPEER"'
        ' "CURLOPT_PROXY_SSL_VERIFYHOST") (#match? @z "^0[lL]?$")) @hit',
    )
)
_BIND = '((identifier) @hit (#any-of? @hit "INADDR_ANY" "in6addr_any"))'


def _rules(language: str) -> tuple[PatternRule, ...]:
    return (
        _rule("c.gets", "gets", language),
        _rule("c.strcpy_strcat", "strcpy strcat stpcpy wcscpy", language),
        _rule("c.sprintf", "sprintf vsprintf", language),
        _rule(
            "c.scanf_unbounded", "scanf fscanf sscanf", language, partial(_bounded_scanf, _SCANF_AT)
        ),
        _rule("c.system_popen", "system popen", language, partial(_not_reported, _COMMAND_AT)),
        _rule(
            "c.printf_format_string",
            "printf fprintf syslog",
            language,
            partial(_not_reported, _FORMAT_AT),
        ),
        _rule("c.tmpnam_mktemp", "tmpnam tempnam mktemp", language),
        PatternRule("c.bind_all_interfaces", language, _BIND, words=("INADDR_ANY", "in6addr_any")),
        PatternRule(
            "c.tls_old_version",
            language,
            _calls(_OLD_METHODS, language) + "\n" + _MIN_PROTO,
            words=("v2_", "v3_", "TLSv1_", "_min_proto_version"),
        ),
        PatternRule("c.weak_cipher", language, _WEAK_CIPHER, words=_CIPHER_WORDS),
        _rule(
            "c.weak_hash",
            "MD4 MD4_Init MD5 MD5_Init SHA1 SHA1_Init EVP_md4 EVP_md5 EVP_sha1",
            language,
        ),
        PatternRule(
            "c.tls_verify_off",
            language,
            _TLS_VERIFY,
            words=("SSL_VERIFY_NONE", "SSL_VERIFYPEER", "SSL_VERIFYHOST"),
        ),
    )


RULES = _rules("c") + _rules("cpp")
_CLIENT = re.compile(rb"SSL_connect|_client_method|SSL_set_connect_state")


def _server_only(client: list[bool], hit: Node, source: bytes, _resolve: Resolve) -> bool:
    """SSL_VERIFY_NONE is the usual setting on a TLS server (it asks no client certificate), so
    it is kept only in a file that also connects as a client; curl is always a client. The
    file is searched once (`client` is the file's)."""
    function = hit.child_by_field_name("function")
    if (
        function is not None
        and source[function.start_byte : function.end_byte] == b"curl_easy_setopt"
    ):
        return False
    if not client:
        client.append(_CLIENT.search(source) is not None)
    return not client[0]


def scan(language: str, tree: tree_sitter.Tree, source: bytes, budget: Budget) -> list[RawHit]:
    exempt = partial(_server_only, [])
    rules = [r._replace(exempt=exempt) if r.rule_id == "c.tls_verify_off" else r for r in RULES]
    return run_rules(language, tree, source, rules, budget)
