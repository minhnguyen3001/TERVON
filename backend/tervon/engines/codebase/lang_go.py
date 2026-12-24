"""Go pattern rules (rule text lives in rules.py).

The file's imports are resolved: `"os/exec"` binds `exec` (the last path part; a `/v2`-style
suffix is dropped) and `x "os/exec"` binds `x`, so exec.Command, md5/sha1 New and Sum,
unsafe.Pointer and fmt.Sprintf match through the name the file binds, and a package of the
same name from another path does not count. At most MAX_IMPORTS import specs are read per file;
the rest are counted as import_cap. A "written-out" string is a string literal (interpreted or
raw) or string literals joined with +.
NOT detected: dot imports (`. "os/exec"`; blank `_` imports cannot be called), a name rebound
after import, escapes in a shell name (`"\\x73h"`), shells other than sh, bash, /bin/sh and
/bin/bash, a command, query or setting held in a variable or built on an earlier line,
`InsecureSkipVerify` set to anything but the literal true or in an assignment of more than one
value, md5.New or sha1.New passed as a function value (`hmac.New(sha1.New, k)`), `crypto.MD5`.
Known false positives: Query, QueryRow, QueryContext, QueryRowContext, Exec and ExecContext on
any receiver count, and `InsecureSkipVerify: true` in any composite literal; past 1,000 x.New
or x.Sum calls in one file the rest are counted as rule_cap, not examined.
Network, TLS, cipher, cookie and token rules read only values written out in the literal or
call. NOT detected: cors options built in a variable or a function, MinVersion left unset
(Go's default is TLS 1.2). Known false positives: SigningMethodNone or
UnsafeAllowNoneSignatureType anywhere is reported, also in a check that refuses it (no callee
or import check), and any Listen address starting with 0.0.0.0: or [::]:.
"""

from functools import partial

import tree_sitter

from tervon.engines.codebase.budget import Budget, SkipReason
from tervon.engines.codebase.patterns import (
    Exempt,
    Node,
    PatternRule,
    Resolve,
    Resolver,
    full_name,
    kind_exempt,
    named_items,
    run_rules,
)
from tervon.engines.codebase.secrets import RawHit

MAX_IMPORTS = 2000  # import specs read per file; the rest are counted as import_cap
_STRINGS = {"interpreted_string_literal", "raw_string_literal"}
_NUMBERS = {"int_literal", "float_literal", "imaginary_literal", "rune_literal"}
_SHELLS = {b"sh", b"bash", b"/bin/sh", b"/bin/bash"}
_RAND_ID = "go.math_rand_secret"  # its exempt check is bound to each file's imports in scan


def _quoted(names: str) -> str:
    return " ".join(f'"{n}"' for n in names.split())


def _package_call(names: str) -> str:
    """`pkg.Name(...)` for each of `names`; `pkg.Name` is captured for `calls`."""
    return (
        "(call_expression function: (selector_expression operand: (identifier) field:"
        f" (field_identifier) @name) @callee (#any-of? @name {_quoted(names)})) @hit"
    )


_SQL_METHODS = "Query QueryRow QueryContext QueryRowContext Exec ExecContext"
_SQL = (
    "(call_expression function: (selector_expression field: (field_identifier) @name)"
    f" (#any-of? @name {_quoted(_SQL_METHODS)})) @hit"
)
_TLS = "\n".join(
    (
        "(keyed_element key: (literal_element (identifier) @k) value: (literal_element (true))"
        ' (#eq? @k "InsecureSkipVerify")) @hit',
        "(assignment_statement left: (expression_list . (selector_expression field:"
        " (field_identifier) @k) .) right: (expression_list . (true) .)"
        ' (#eq? @k "InsecureSkipVerify")) @hit',
    )
)
_RAND = (
    "(import_spec path: [(interpreted_string_literal (interpreted_string_literal_content) @p)"
    ' (raw_string_literal (raw_string_literal_content) @p)] (#any-of? @p "math/rand"'
    ' "math/rand/v2")) @hit'
)
_UNSAFE = "\n".join(
    (
        "(qualified_type package: (package_identifier) name: (type_identifier) @name"
        ' (#eq? @name "Pointer")) @hit @callee',
        "(selector_expression operand: (identifier) field: (field_identifier) @name"
        ' (#eq? @name "Pointer")) @hit @callee',
    )
)


_GO_STRING = "(interpreted_string_literal (interpreted_string_literal_content) @v)"
_ANY_ADDRESS = r'(#match? @v "^(0\\.0\\.0\\.0|\\[::\\]):")'
_LISTEN = _quoted("Listen ListenAndServe ListenAndServeTLS ListenPacket ListenTLS")
_BIND = "\n".join(
    (
        "(call_expression function: (selector_expression field: (field_identifier) @name)"
        f" arguments: (argument_list {_GO_STRING}) (#any-of? @name {_LISTEN}) {_ANY_ADDRESS})"
        " @hit",
        f"(keyed_element key: (literal_element (identifier) @k) value: (literal_element"
        f' {_GO_STRING}) (#eq? @k "Addr") {_ANY_ADDRESS}) @hit',
    )
)
_CORS = (
    "(composite_literal type: (qualified_type package: (package_identifier) @p name:"
    ' (type_identifier) @t) body: (literal_value) (#eq? @p "cors") (#any-of? @t "Options"'
    ' "Config")) @hit'
)
_CORS_ALONE = (
    _CORS + "\n(call_expression function: (selector_expression field: (field_identifier) @m)"
    f" arguments: (argument_list . {_GO_STRING.replace('@v', '@k')} . {_GO_STRING})"
    ' (#any-of? @m "Set" "Add" "Header") (#match? @k "^[Aa]ccess-[Cc]ontrol-[Aa]llow-[Oo]rigin$")'
    ' (#eq? @v "*")) @hit'
)
_ORIGIN_KEYS = {b"AllowedOrigins", b"AllowOrigins"}


def _cors_kind(budget: Budget, hit: Node, source: bytes) -> int:
    """0: no origin of "*"; 1: "*" alone; 2: "*" (or AllowAllOrigins: true) with
    AllowCredentials: true in the same cors.Options or cors.Config literal. A header is "*"
    alone."""
    if hit.type != "composite_literal":
        return 1
    star = credentials = False
    for element in named_items(hit.child_by_field_name("body"), budget):
        key, value = element.child_by_field_name("key"), element.child_by_field_name("value")
        if element.type != "keyed_element" or key is None or value is None:
            continue
        name, inner = _text(key, source), value.named_child(0)
        if inner is None:
            continue
        if name in _ORIGIN_KEYS and inner.type == "composite_literal":
            items = named_items(inner.child_by_field_name("body"), budget)
            star = star or any(_text(i, source) == b'"*"' for i in items)
        star = star or (name == b"AllowAllOrigins" and inner.type == "true")
        credentials = credentials or (name == b"AllowCredentials" and inner.type == "true")
    return 0 if not star else 2 if credentials else 1


_OLD_TLS = '(#any-of? @v "VersionTLS10" "VersionTLS11" "VersionSSL30")'
_TLS_OLD = "\n".join(
    (
        "(keyed_element key: (literal_element (identifier) @k) value: (literal_element"
        f' (selector_expression field: (field_identifier) @v)) (#eq? @k "MinVersion") {_OLD_TLS})'
        " @hit",
        "(assignment_statement left: (expression_list . (selector_expression field:"
        " (field_identifier) @k) .) right: (expression_list . (selector_expression field:"
        f' (field_identifier) @v) .) (#eq? @k "MinVersion") {_OLD_TLS}) @hit',
    )
)
_COOKIE = (
    "(composite_literal type: (qualified_type package: (package_identifier) @p name:"
    " (type_identifier) @t) body: (literal_value (keyed_element key: (literal_element"
    ' (identifier) @k) value: (literal_element (false))) @hit) (#eq? @p "http")'
    ' (#eq? @t "Cookie") (#any-of? @k "Secure" "HttpOnly"))'
)
_JWT = (
    "(selector_expression field: (field_identifier) @f"
    ' (#any-of? @f "SigningMethodNone" "UnsafeAllowNoneSignatureType")) @hit'
)
_CORS_HIGH = "go.cors_any_origin_credentials"
_CORS_LOW = "go.cors_any_origin"


def _text(node: Node, source: bytes) -> bytes:
    return source[node.start_byte : node.end_byte]


def _arguments(call: Node, limit: int | None = None) -> list[Node]:
    """The call's first `limit` arguments (all without one), comments skipped, in one cursor
    walk."""
    args = call.child_by_field_name("arguments")
    cursor = args.walk() if args is not None else None
    more = cursor is not None and cursor.goto_first_child()
    out: list[Node] = []
    while more and cursor is not None and (limit is None or len(out) < limit):
        node = cursor.node
        if node is not None and node.is_named and node.type != "comment":
            out.append(node)
        more = cursor.goto_next_sibling()
    return out


def _joined(node: Node) -> bool:
    return (
        node.type == "binary_expression"
        and getattr(node.child_by_field_name("operator"), "type", None) == "+"
    )


def _written_out(node: Node) -> bool:
    """A string literal, or string literals joined with + (a walk of the literal parts only:
    any other node ends it)."""
    stack = [node]
    while stack:
        current = stack.pop()
        if _joined(current):
            stack.extend(n for n in current.children if n.is_named and n.type != "comment")
        elif current.type not in _STRINGS:
            return False
    return True


def _string(node: Node, source: bytes) -> bytes | None:
    """A single string literal's contents as written (escapes not decoded)."""
    return _text(node, source)[1:-1] if node.type in _STRINGS else None


def _method(hit: Node, source: bytes) -> bytes:
    function = hit.child_by_field_name("function")
    field = function.child_by_field_name("field") if function is not None else None
    return b"" if field is None else _text(field, source)


def _not_a_shell_command(hit: Node, source: bytes, _resolve: Resolve) -> bool:
    """True (dropped) unless the call is exec.Command(shell, "-c", not written out); in
    CommandContext the shell is the second argument."""
    at = 1 if _method(hit, source) == b"CommandContext" else 0
    args = _arguments(hit, at + 3)
    if len(args) < at + 3:
        return True
    shell, flag, script = args[at:]
    return not (
        _string(shell, source) in _SHELLS
        and _string(flag, source) == b"-c"
        and not _written_out(script)
    )


def _query_not_built(hit: Node, source: bytes, resolve: Resolve) -> bool:
    """True (dropped) unless the query (second argument in the *Context methods) is built with
    + or fmt.Sprintf from something not written out."""
    at = 1 if _method(hit, source).endswith(b"Context") else 0
    args = _arguments(hit, at + 1)
    if len(args) <= at:
        return True
    query = args[at]
    if _joined(query):
        return _written_out(query)
    function = query.child_by_field_name("function") if query.type == "call_expression" else None
    if full_name(source, function, resolve) == "fmt.Sprintf":
        return all(_written_out(a) or a.type in _NUMBERS for a in _arguments(query))
    return True


def _not_first_next_to_crypto(state: dict[str, bool], *_: object) -> bool:
    """True (dropped) unless the file imports a crypto/ package and no math/rand import of it
    was reported yet (one finding per file)."""
    if state["reported"] or not state["crypto"]:
        return True
    state["reported"] = True
    return False


RULES = (
    PatternRule(
        "go.exec_command_shell",
        "go",
        _package_call("Command CommandContext"),
        frozenset({"os/exec.Command", "os/exec.CommandContext"}),
        _not_a_shell_command,
        words=("Command",),
    ),
    PatternRule("go.sql_concat", "go", _SQL, exempt=_query_not_built, words=("Query", "Exec")),
    PatternRule("go.tls_insecure_skip_verify", "go", _TLS, words=("InsecureSkipVerify",)),
    PatternRule(
        "go.weak_hash",
        "go",
        _package_call("New Sum"),
        frozenset({f"crypto/{h}.{f}" for h in ("md5", "sha1") for f in ("New", "Sum")}),
        words=("crypto/md5", "crypto/sha1"),
    ),
    PatternRule(_RAND_ID, "go", _RAND, words=("math/rand",)),
    PatternRule(
        "go.unsafe_pointer", "go", _UNSAFE, frozenset({"unsafe.Pointer"}), words=("Pointer",)
    ),
    PatternRule("go.bind_all_interfaces", "go", _BIND, words=('"0.0.0.0:', '"[::]:')),
    PatternRule(_CORS_HIGH, "go", _CORS, words=("AllowCredentials",)),
    PatternRule(_CORS_LOW, "go", _CORS_ALONE, words=("cors", "ccess-")),
    PatternRule(
        "go.tls_old_version", "go", _TLS_OLD, words=("VersionTLS10", "VersionTLS11", "VersionSSL30")
    ),
    PatternRule(
        "go.weak_cipher",
        "go",
        _package_call("NewCipher NewTripleDESCipher"),
        frozenset(
            {"crypto/des.NewCipher", "crypto/des.NewTripleDESCipher", "crypto/rc4.NewCipher"}
        ),
        words=("crypto/des", "crypto/rc4"),
    ),
    PatternRule("go.cookie_insecure", "go", _COOKIE, words=("Cookie",)),
    PatternRule(
        "go.jwt_no_verify", "go", _JWT, words=("SigningMethodNone", "UnsafeAllowNoneSignatureType")
    ),
)

# An import list is captured whole and walked here, not matched one spec at a time.
_IMPORTS = "\n".join(
    (
        "(import_declaration (import_spec) @spec)",
        "(import_declaration (import_spec_list) @specs)",
    )
)


def _default_name(path: str) -> str:
    parts = path.split("/")
    if len(parts) > 1 and parts[-1][:1] == "v" and parts[-1][1:].isdigit():
        return parts[-2]  # math/rand/v2 is package rand
    return parts[-1]


def _imports(
    budget: Budget, state: dict[str, bool], matches: list[dict[str, list[Node]]], source: bytes
) -> Resolve:
    """Maps each local name to its import path. At most MAX_IMPORTS specs are read per file;
    the rest, and paths over 200 bytes (not resolved), are counted as import_cap. Records in
    `state` whether a crypto/ package is imported."""
    aliases: dict[str, str] = {}
    read = 0
    skipped = 0

    def add(spec: Node) -> None:
        nonlocal read, skipped
        if read == MAX_IMPORTS:
            skipped += 1
            return
        read += 1
        path_node, name = spec.child_by_field_name("path"), spec.child_by_field_name("name")
        if path_node is None:
            return
        if path_node.end_byte - path_node.start_byte > 202:  # 200 bytes inside the quotes
            skipped += 1  # not resolved: counted, same unit (import entries)
            return
        path = _text(path_node, source)[1:-1].decode("utf-8", "replace")
        state["crypto"] = state["crypto"] or path.startswith("crypto/")
        if name is None:
            aliases[_default_name(path)] = path
        elif name.type == "package_identifier":  # not `.` or `_`
            aliases[_text(name, source).decode("utf-8", "replace")] = path

    for caps in matches:
        if "spec" in caps:
            add(caps["spec"][0])
            continue
        cursor = caps["specs"][0].walk()
        more = cursor.goto_first_child()
        while more:
            if cursor.node is not None and cursor.node.type == "import_spec":
                add(cursor.node)
            more = cursor.goto_next_sibling()
    if skipped:
        budget.skip(SkipReason.IMPORT_CAP, skipped)

    def resolve(full: str) -> str:
        head, dot, rest = full.partition(".")
        return aliases.get(head, head) + dot + rest

    return resolve


def scan(tree: tree_sitter.Tree, source: bytes, budget: Budget) -> list[RawHit]:
    state = {"crypto": False, "reported": False}  # this file's
    cors = partial(_cors_kind, budget)
    cache: dict[tuple[int, int], int] = {}  # this file's
    per_file: dict[str, Exempt] = {  # exempt checks bound to this file's imports and budget
        _RAND_ID: partial(_not_first_next_to_crypto, state),
        _CORS_HIGH: kind_exempt(cache, cors, 2),
        _CORS_LOW: kind_exempt(cache, cors, 1),
    }
    rules = [r._replace(exempt=per_file[r.rule_id]) if r.rule_id in per_file else r for r in RULES]
    return run_rules(
        "go", tree, source, rules, budget, Resolver(_IMPORTS, partial(_imports, budget, state))
    )
