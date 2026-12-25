"""Rust pattern rules (rule text lives in rules.py).

Calls are matched as written: an associated function by its path's last name (`Command::new`,
`md5::compute`, `CorsLayer::permissive`, also with a crate path such as `std::process::` or
type arguments such as `ecb::Encryptor::<Aes128>`) and a method by its name on any receiver;
`use` aliases are not resolved. A finding is on the first line of its call (for a call chain,
the chain's first line). A value "not written out" holds a lower-case name (a variable, field,
function or method: `cmd`, `self.script`, `get()`) or `self`, outside a path; text built only
from literals, constants and paths (`SCRIPT`, `String::from("x")`, `config::cmd()`) is written
out. A macro's arguments are tokens, not code: TERVON reads only the strings and names in them,
so `format!("... {}", id)` or `format!("... {id}")` is built from parts, and code inside a
macro (`println!("{}", unsafe { *p })`, `vec![Command::new(..)]`) is not checked by the call
rules.
NOT detected: macro output (sqlx's `query!` macros are checked when the program is built and
are not reported), a command or query built on an earlier line or in another statement
(`let q = format!(..); conn.execute(&q, ..)`, `let mut c = Command::new("sh"); c.arg("-c")`),
SQL joined with `+` or `push_str`, functions imported by name (`use md5::compute; compute(x)`),
`<Md5 as Digest>::new()` and other qualified paths, a value given by a path call
(`Config::cmd()`), `unsafe fn`, `unsafe impl` and unsafe code inside a macro, rustls custom
certificate verifiers (`dangerous().with_custom_certificate_verifier`), ring's
`SHA1_FOR_LEGACY_USE_ONLY`, HMAC with MD5 or SHA-1, `Ipv4Addr::UNSPECIFIED` outside a bind or
socket address call, combined shell flags (`sh -xc`), a RustCrypto cipher type named without
its crate in the path or a `use des::` (or rc2::, rc4::, blowfish::, cast5::, idea::) line,
cookie flags left out, settings read from files (Rocket.toml), random
numbers used as secrets (no rule yet), and test code inline in a file (`#[cfg(test)] mod
tests` is not a test folder).
Known false positives: Md5:: and Sha1:: functions for uses that are not security (git object
hashes, checksums); any lower-case name in a format! call counts, also a value already
checked or quoted, and a path's lower-case segment among a macro's tokens (`format!("{}",
Table::name())`); every query, execute, prepare and the other query methods on any receiver
count when given format!; `set_verify(SslVerifyMode::NONE)` counts in a file that names
SslConnector or tls_client anywhere (also in a comment or for another connection);
`.secure(false)` and `.http_only(false)` count when the 500 bytes before their name mention a
cookie or session; a credentials setting (allow_credentials(true), supports_credentials(),
Access-Control-Allow-Credentials) anywhere in the file, also in a comment, makes an any-origin
setting the HIGH rule.
The rules share one query (patterns for associated function calls by their path's last name,
calls by function or method name, query calls given a macro first, and unsafe blocks); each
rule takes its own names. No check reads parent links (each costs the node's depth): a Command
chain is found going down from the root. Past a file's patterns.FILE_STEPS tree nodes looked at
by these checks, the rest of its checks are not made and are counted as rule_cap. The
method-call query grows with the square of a call chain's length, as in the other languages: a
chain of tens of thousands of links reaches the deadline, which is counted.
"""

import re
from collections.abc import Callable
from functools import partial

import tree_sitter

from tervon.engines.codebase.budget import Budget, SkipReason
from tervon.engines.codebase.patterns import (
    Exempt,
    FileSteps,
    Node,
    PatternRule,
    Resolve,
    holds,
    kind_exempt,
    named_items,
    run_rules,
    text,
)
from tervon.engines.codebase.secrets import RawHit

MAX_LINKS = 50  # links of one Command chain read (`.arg(..)` calls); the rest counted


class _File(FileSteps):
    """One file's checks (patterns.FileSteps), whether it allows credentials and whether it
    makes TLS client connections."""

    def __init__(self, root: Node, source: bytes, budget: Budget) -> None:
        super().__init__(root, source, budget)
        self.credentials: bool | None = None
        self.client: bool | None = None
        self.crates: dict[bytes, bool] = {}  # whether the file uses each cipher crate


def _head(node: Node | None, source: bytes, n: int = 200) -> bytes:
    """The node's first `n` bytes (a long node is not copied whole)."""
    if node is None:
        return b""
    return source[node.start_byte : min(node.end_byte, node.start_byte + n)]


def _flat(node: Node | None, source: bytes) -> bytes:
    """The node's first 200 bytes without white space."""
    return b"".join(_head(node, source).split())


def _function(call: Node) -> Node | None:
    """The call's function, under type arguments (`decode::<C>`)."""
    function = call.child_by_field_name("function")
    if function is not None and function.type == "generic_function":
        function = function.child_by_field_name("function")
    return function


_KINDS = {"scoped_identifier": "path", "field_expression": "method", "identifier": "function"}


def _kind(call: Node) -> str:
    """path (`Command::new(..)`), method (`x.secure(..)`), function (`query(..)`) or ""."""
    function = _function(call)
    return _KINDS.get(function.type, "") if function is not None else ""


def _name(call: Node, source: bytes) -> bytes:
    """An associated function's or method's own name (`new` in `Command::new`)."""
    function = _function(call)
    if function is None:
        return b""
    if function.type == "scoped_identifier":
        return _head(function.child_by_field_name("name"), source)
    if function.type == "field_expression":
        return _head(function.child_by_field_name("field"), source)
    return _head(function, source)


def _args(call: Node | None, limit: int) -> list[Node]:
    """The call's first `limit` arguments (comments are passed over), in one walk of at most
    `limit` + 20 nodes."""
    args = call.child_by_field_name("arguments") if call is not None else None
    cursor = args.walk() if args is not None else None
    more = cursor is not None and cursor.goto_first_child()
    out: list[Node] = []
    seen = 0
    while more and cursor is not None and len(out) < limit and seen < limit + 20:
        node = cursor.node
        if node is not None and node.is_named:
            seen += 1
            if "comment" not in node.type and node.type != "attribute_item":
                out.append(node)
        more = cursor.goto_next_sibling()
    return out


def _first(call: Node | None) -> Node | None:
    return next(iter(_args(call, 1)), None)


_WRAPPERS = frozenset({"reference_expression", "unary_expression", "parenthesized_expression"})
_AS_TEXT = frozenset({b"as_str", b"as_ref", b"to_string", b"to_owned", b"as_bytes", b"into"})


def _unwrap(node: Node | None, source: bytes) -> Node | None:
    """Under `&`, `*`, parentheses and `.as_str()`-like calls with no arguments."""
    for _ in range(8):
        if node is not None and node.type in _WRAPPERS:
            node = node.named_child(node.named_child_count - 1)
            continue
        function = node.child_by_field_name("function") if node is not None else None
        if (
            node is not None
            and function is not None
            and function.type == "field_expression"
            and _name(node, source) in _AS_TEXT
            and not _args(node, 1)
        ):
            node = function.child_by_field_name("value")
            continue
        break
    return node


_STRINGS = frozenset({"string_literal", "raw_string_literal"})


def _plain(node: Node | None, source: bytes) -> bytes | None:
    """A string literal's contents as written (no escape inside)."""
    if node is None or node.type not in _STRINGS:
        return None
    if node.named_child_count == 0:
        return b""
    content = node.named_child(0)
    if node.named_child_count > 1 or content is None or content.type != "string_content":
        return None
    return text(content, source)


_PATHS = frozenset({"scoped_identifier", "scoped_type_identifier"})  # not entered


def _value_in(f: _File, node: Node | None) -> bool:
    """Not written out: a lower-case name (not in a path or a macro's name) or self inside
    (unknown past the allowance: no). No parent links are read (each costs the node's depth)."""
    macros: set[int] = set()  # start bytes of the macro names met (`format` in format!)

    def value(n: Node) -> bool:
        if n.type == "macro_invocation":
            name = n.child_by_field_name("macro")
            if name is not None:
                macros.add(name.start_byte)
            return False
        if n.type == "self":
            return True
        if n.type != "identifier":
            return False
        first = f.source[n.start_byte : n.start_byte + 1]
        return (first == b"_" or first.islower()) and n.start_byte not in macros

    return holds(f, node, value, _PATHS) is True


_INLINE = re.compile(rb"\{[a-z_]")  # an inline `{name}` placeholder (after `{{` is dropped)


def _format_built(f: _File, node: Node | None) -> bool:
    """A format! call whose format string has an inline `{name}` placeholder or whose other
    arguments hold a value (read as tokens: the macro is not expanded)."""
    if node is None or node.type != "macro_invocation":
        return False
    macro = node.child_by_field_name("macro")
    if _head(macro, f.source).rpartition(b"::")[2] != b"format":
        return False
    tree = next((c for c in node.named_children if c.type == "token_tree"), None)
    items = named_items(tree, f.budget)
    if not items:
        return False
    if items[0].type in _STRINGS:
        if items[0].end_byte - items[0].start_byte > 100_000:
            f.budget.skip(SkipReason.RULE_CAP)  # not searched
        elif _INLINE.search(text(items[0], f.source).replace(b"{{", b"")):
            return True
        items = items[1:]
    return any(_value_in(f, item) for item in items)


def _sql(f: _File, hit: Node, source: bytes) -> bool:
    """A query or execute call whose first argument is a format! built from parts."""
    return _format_built(f, _unwrap(_first(hit), source))


_SHELLS = frozenset(
    b"sh bash zsh dash ksh fish cmd cmd.exe powershell powershell.exe pwsh pwsh.exe".split()
)
# Exact (any case): `-xc` and other combined flags are not read; -ExecutionPolicy is not -c.
_FLAGS = frozenset({b"-c", b"-lc", b"-ec", b"-command", b"/c"})


def _elements(f: _File, node: Node | None, source: bytes) -> list[Node]:
    """An args list's items: an array (`["-c", cmd]`, `&[..]`) or vec!'s tokens."""
    node = _unwrap(node, source)
    if node is not None and node.type == "macro_invocation":
        node = next((c for c in node.named_children if c.type == "token_tree"), None)
    elif node is None or node.type != "array_expression":
        return []
    return named_items(node, f.budget)


def _ancestors(f: _File, hit: Node) -> list[Node] | None:
    """The nodes from the root down to the hit's parent, found going down from the root (each
    counted in the file's allowance; None past it). Parent links are not read: each costs the
    node's depth."""
    out: list[Node] = []
    node: Node | None = f.root
    while node is not None and node != hit:
        if not f.step():
            return None
        out.append(node)
        node = node.child_with_descendant(hit)
    return out


def _shell(f: _File, hit: Node, source: bytes) -> bool:
    """Command::new of a shell, then in the same chain a -c (or /C) argument and after it an
    argument not written out."""
    if _kind(hit) != "path" or _name(hit, source) != b"new":
        return False
    program = _plain(_first(hit), source)
    if program is None or program.replace(b"\\", b"/").rpartition(b"/")[2].lower() not in _SHELLS:
        return False
    above = _ancestors(f, hit)
    if above is None:
        return False
    items: list[Node] = []
    for links in range(MAX_LINKS + 1):
        field = above.pop() if above else None
        call = above.pop() if above else None
        if field is None or field.type != "field_expression" or call is None:
            break
        if call.type != "call_expression":
            break
        if links == MAX_LINKS:
            f.budget.skip(SkipReason.RULE_CAP)  # the rest of the chain is not read
            break
        method = _name(call, source)
        if method == b"arg":
            items += _args(call, 1)
        elif method == b"args":
            items += _elements(f, _first(call), source)
    for i, item in enumerate(items):
        flag = _plain(_unwrap(item, source), source)
        if flag is not None and flag.lower() in _FLAGS:
            return any(_value_in(f, later) for later in items[i + 1 :])
    return False


def _true(node: Node | None, source: bytes) -> bool:
    return node is not None and node.type == "boolean_literal" and text(node, source) == b"true"


def _false(node: Node | None, source: bytes) -> bool:
    return node is not None and node.type == "boolean_literal" and text(node, source) == b"false"


def _verify_off(f: _File, hit: Node, source: bytes) -> bool:
    """danger_accept_invalid_certs or danger_accept_invalid_hostnames given true, or OpenSSL's
    set_verify given SslVerifyMode::NONE in a file that makes client connections."""
    if _kind(hit) != "method":
        return False
    first = _first(hit)
    if _name(hit, source).startswith(b"danger_"):
        return _true(first, source)
    if not _flat(first, source).endswith(b"SslVerifyMode::NONE"):
        return False
    if f.client is None:
        f.client = b"SslConnector" in source or b"tls_client" in source
    return f.client


def _path_text(hit: Node, source: bytes) -> bytes:
    """An associated function call's path, flat (`ecb::Encryptor::<Aes128>`)."""
    function = _function(hit)
    return _flat(function.child_by_field_name("path") if function is not None else None, source)


def _weak_hash(f: _File, hit: Node, source: bytes) -> bool:
    """md5::compute (any md5:: function), Md5:: or Sha1:: functions, MessageDigest::md5 or
    sha1, or openssl::sha::sha1."""
    if _kind(hit) != "path":
        return False
    last = _path_text(hit, source).rpartition(b"::")[2]
    name = _name(hit, source)
    if last == b"MessageDigest":
        return name in (b"md5", b"sha1")
    if last == b"sha":
        return name == b"sha1"
    return last in (b"md5", b"Md5", b"Sha1")


_CRATES = {  # RustCrypto type: its crate
    b"Des": b"des",
    b"TdesEde2": b"des",
    b"TdesEde3": b"des",
    b"TdesEee2": b"des",
    b"TdesEee3": b"des",
    b"Rc2": b"rc2",
    b"Rc4": b"rc4",
    b"Blowfish": b"blowfish",
    b"BlowfishLE": b"blowfish",
    b"Cast5": b"cast5",
    b"Idea": b"idea",
}
_WEAK_TYPES = frozenset(_CRATES)
_WEAK_OPENSSL = re.compile(rb"(?:des|rc2|rc4|bf|cast5|idea|seed)(?:_|$)")
_WORDS = re.compile(rb"\w+")


def _weak_cipher(f: _File, hit: Node, source: bytes) -> bool:
    """openssl Cipher::des_*, rc2, rc4, bf_*, cast5_*, idea_*, seed_* or any *_ecb, a RustCrypto
    DES, triple DES, RC2, RC4, Blowfish, CAST5 or IDEA type's function (its crate in the path,
    `des::Des::new`, or `use des::` in the file), or ecb::Encryptor
    (or a mode's Encryptor/Decryptor of one of those types)."""
    if _kind(hit) != "path":
        return False
    path = _path_text(hit, source)
    last = path.rpartition(b"::")[2]
    if last == b"Cipher":
        name = _name(hit, source)
        return _WEAK_OPENSSL.match(name) is not None or name.endswith(b"_ecb")
    if last in _WEAK_TYPES:  # only with its crate in the path or a `use` of it in the file
        crate = _CRATES[last]
        if f"{crate.decode()}::".encode() in path.split(b"<")[0]:
            return True
        if crate not in f.crates:
            f.crates[crate] = b"use " + crate + b"::" in source  # once per crate per file
        return f.crates[crate]
    if b"<" not in path:
        return False
    outer, _, args = path.partition(b"<")
    if not outer.removesuffix(b"::").endswith((b"Encryptor", b"Decryptor")):
        return False
    return outer.startswith(b"ecb::") or bool(_WEAK_TYPES.intersection(_WORDS.findall(args)))


_ANY_ADDRESS = (b"0.0.0.0", b"::", b"[::]")


def _any_address(node: Node | None, source: bytes) -> bool:
    """An address on every interface: "0.0.0.0[:port]" or "[::]:port" (also parsed), a
    ("0.0.0.0", port) tuple, [0, 0, 0, 0] or Ipv4Addr/Ipv6Addr::UNSPECIFIED, under at most
    eight calls, references or tuples."""
    for _ in range(8):
        node = _unwrap(node, source)
        if node is None:
            return False
        address = _plain(node, source)
        if address is not None:
            return address in _ANY_ADDRESS or address.startswith((b"0.0.0.0:", b"[::]:"))
        if node.type == "array_expression":
            return _flat(node, source) == b"[0,0,0,0]"
        if node.type == "scoped_identifier":
            return _flat(node, source).endswith((b"v4Addr::UNSPECIFIED", b"v6Addr::UNSPECIFIED"))
        if node.type == "tuple_expression":
            node = node.named_child(0)
        elif node.type == "try_expression":
            node = node.named_child(0)
        elif node.type == "call_expression":
            function = node.child_by_field_name("function")
            if function is not None and function.type == "generic_function":
                function = function.child_by_field_name("function")
            if function is not None and function.type == "field_expression":
                node = function.child_by_field_name("value")  # "0.0.0.0:80".parse()
            else:
                node = _first(node)  # SocketAddr::from(..), IpAddr::V4(..)
        else:
            return False
    return False


_BIND_TYPES = frozenset({b"TcpListener", b"UdpSocket", b"Server"})


def _bind(f: _File, hit: Node, source: bytes) -> bool:
    """TcpListener::bind, UdpSocket::bind or Server::bind, a bind*, or warp's run, method, or
    SocketAddr::from or new, given an address on every interface."""
    kind = _kind(hit)
    if kind == "path":
        last = _path_text(hit, source).rpartition(b"::")[2]
        name = _name(hit, source)
        if not (
            (last in _BIND_TYPES and name == b"bind")
            or (last.startswith(b"SocketAddr") and name in (b"from", b"new"))
        ):
            return False
    elif kind != "method":
        return False
    return _any_address(_first(hit), source)


_ACAO = b"access-control-allow-origin"
# Literals first, searched once per file; `\s*` before a literal is linear.
_CREDENTIALS = re.compile(
    rb"allow_credentials\(\s*true|supports_credentials\(|access[-_]control[-_]allow[-_]credentials",
    re.IGNORECASE,
)


def _star(node: Node | None, source: bytes) -> bool:
    """Any origin: Any, AllowOrigin::any() or mirror_request(), "*" (also parsed) or
    HeaderValue::from_static("*")."""
    flat = _flat(node, source)
    last = flat.rpartition(b"::")[2]
    return last in (b"Any", b"any()", b"mirror_request()", b'from_static("*")') or (
        flat == b'"*"' or flat.startswith(b'"*".')
    )


def _header_name(node: Node | None, source: bytes) -> bool:
    name = _plain(node, source)
    if name is not None:
        return name.lower() == _ACAO
    return _flat(node, source).rpartition(b"::")[2] == b"ACCESS_CONTROL_ALLOW_ORIGIN"


def _cors_kind(f: _File, hit: Node, source: bytes) -> int:
    """0: not any origin; 1: CorsLayer::permissive(), allow_origin(Any) (or another any
    origin), allow_any_origin(), allowed_origin("*"), send_wildcard(), or an
    Access-Control-Allow-Origin header set to "*"; 2: actix Cors::permissive() or tower-http
    CorsLayer::very_permissive() (they allow credentials), or 1 in a file that allows
    credentials."""
    kind = _kind(hit)
    name = _name(hit, source)
    if kind == "path":
        last = _path_text(hit, source).rpartition(b"::")[2]
        if name == b"very_permissive" or (last == b"Cors" and name == b"permissive"):
            return 2
        star = name == b"permissive"
    elif kind == "method":
        args = _args(hit, 2)
        if name in (b"allow_any_origin", b"send_wildcard"):
            star = True
        elif name in (b"allow_origin", b"allowed_origin"):
            star = len(args) == 1 and _star(args[0], source)
        else:
            if len(args) == 1 and args[0].type == "tuple_expression":
                args = named_items(args[0], f.budget)[:3]
            star = len(args) == 2 and _header_name(args[0], source) and _star(args[1], source)
    else:
        return 0
    if not star:
        return 0
    if f.credentials is None:
        f.credentials = _CREDENTIALS.search(source) is not None
    return 2 if f.credentials else 1


_COOKIE_CONTEXT = 500  # bytes before a plain secure/http_only call searched for cookie/session


def _cookie(f: _File, hit: Node, source: bytes) -> bool:
    """set_secure, set_http_only, with_secure, with_http_only, cookie_secure or
    cookie_http_only given false, or secure or http_only given false where the bytes before
    name a cookie or session."""
    if _kind(hit) != "method" or not _false(_first(hit), source):
        return False
    if _name(hit, source) not in (b"secure", b"http_only"):
        return True
    function = _function(hit)
    end = function.end_byte if function is not None else hit.start_byte
    before = source[max(0, end - _COOKIE_CONTEXT) : end].lower()
    return b"cookie" in before or b"session" in before


_OLD_TLS = frozenset({b"TLS1", b"TLS1_1", b"SSL3", b"Tlsv10", b"Tlsv11", b"Sslv3"})


def _tls_old(f: _File, hit: Node, source: bytes) -> bool:
    """OpenSSL's set_min_proto_version or set_max_proto_version given SslVersion::TLS1, TLS1_1
    or SSL3, or native-tls min_protocol_version or max_protocol_version given
    Protocol::Tlsv10, Tlsv11 or Sslv3."""
    if _kind(hit) != "method":
        return False
    flat = _flat(_first(hit), source)
    if b"SslVersion::" not in flat and b"Protocol::" not in flat:
        return False
    return flat.rpartition(b"::")[2].rstrip(b")") in _OLD_TLS


def _jwt(f: _File, hit: Node, source: bytes) -> bool:
    """jsonwebtoken's insecure_disable_signature_validation() or dangerous_insecure_decode."""
    kind = _kind(hit)
    if kind == "path":  # jsonwebtoken::dangerous_insecure_decode..
        return _name(hit, source).startswith(b"dangerous_insecure_decode")
    return kind != ""


def _quoted(names: str) -> str:
    return " ".join(f'"{n}"' for n in names.split())


_CORS_HIGH = "rust.cors_any_origin_credentials"
_CORS_LOW = "rust.cors_any_origin"
_CORS_METHODS = "allow_origin allow_any_origin allowed_origin send_wildcard"
_CORS_METHODS += " header insert insert_header append_header append"
_SQL = "query query_as query_scalar query_with query_as_with sql_query raw_sql execute"
_SQL += " execute_batch batch_execute simple_query query_one query_opt query_raw query_row"
_SQL += " query_map prepare prepare_cached"
_VERSIONS = "set_min_proto_version set_max_proto_version min_protocol_version"
_VERSIONS += " max_protocol_version"
_COOKIE = "secure http_only set_secure set_http_only with_secure with_http_only cookie_secure"
_COOKIE += " cookie_http_only"
_CIPHERS = "Cipher Encryptor Decryptor " + " ".join(n.decode() for n in sorted(_WEAK_TYPES))
_JWT_FUNCTIONS = "dangerous_insecure_decode dangerous_insecure_decode_with_validation"
# Rule id: (path last names of associated function calls, function or method names, query
# functions given a macro first) it takes from the shared query below. Each rule's check tells
# the kinds apart by the hit's node type.
_NAMES: dict[str, tuple[str, str, str]] = {
    "rust.shell_command": ("Command", "", ""),
    "rust.tls_verify_off": (
        "",
        "danger_accept_invalid_certs danger_accept_invalid_hostnames set_verify",
        "",
    ),
    "rust.weak_hash": ("md5 Md5 Sha1 MessageDigest sha", "", ""),
    "rust.sql_format": ("", "", _SQL),
    "rust.bind_all_interfaces": (
        "TcpListener UdpSocket Server SocketAddr SocketAddrV4 SocketAddrV6",
        "bind bind_rustls bind_rustls_021 bind_rustls_0_22 bind_rustls_0_23 bind_openssl run",
        "",
    ),
    _CORS_HIGH: ("CorsLayer Cors", _CORS_METHODS, ""),
    _CORS_LOW: ("CorsLayer Cors", _CORS_METHODS, ""),
    "rust.cookie_insecure": ("", _COOKIE, ""),
    "rust.tls_old_version": ("", _VERSIONS, ""),
    "rust.weak_cipher": (_CIPHERS, "", ""),
    "rust.jwt_no_verify": (
        "jsonwebtoken",
        "insecure_disable_signature_validation " + _JWT_FUNCTIONS,
        "",
    ),
}


def _all(kind: int) -> str:
    return _quoted(" ".join(sorted({n for v in _NAMES.values() for n in v[kind].split()})))


# A format! (or any macro) given first, also under `&`, `&*` or a `.as_str()`-like call.
_MACRO_FIRST = (
    "(arguments . [(macro_invocation) (reference_expression value: [(macro_invocation)"
    " (unary_expression (macro_invocation))]) (call_expression function: (field_expression"
    " value: (macro_invocation)))])"
)
# An associated function's path, its last name as @n (`Command`, `md5`, `ecb::Encryptor::<T>`).
_PATH = (
    "(scoped_identifier path: [(identifier) @n (scoped_identifier name: (identifier) @n)"
    " (generic_type type: [(type_identifier) @n (scoped_identifier name: (identifier) @n)])])"
)
# One walk of four patterns for every rule (an unsafe block has no name: ""). The query
# functions come only with a macro first (most calls of them are given a string or a
# variable); a hit is the call (a call chain's finding is on the chain's first line).
_SHARED = "\n".join(
    (
        f"(call_expression function: [{_PATH} (generic_function function: {_PATH})]"
        f" (#any-of? @n {_all(0)})) @hit",
        "(call_expression function: [(field_expression field: (field_identifier) @n)"
        " (identifier) @n (generic_function function: (identifier) @n)]"
        f" (#any-of? @n {_all(1)})) @hit",
        "(call_expression function: [(field_expression field: (field_identifier) @n)"
        " (identifier) @n (scoped_identifier name: (identifier) @n)"
        " (generic_function function: [(identifier) @n (scoped_identifier name: (identifier) @n)])]"
        f" arguments: {_MACRO_FIRST} (#any-of? @n {_all(2)})) @hit",
        "(unsafe_block) @hit",
    )
)


def _shared(rule_id: str, words: tuple[str, ...]) -> PatternRule:
    names = frozenset(n for kind in _NAMES.get(rule_id, ()) for n in kind.split())
    if rule_id == "rust.unsafe_block":
        names = frozenset({""})  # the unsafe block pattern
    return PatternRule(rule_id, "rust", _SHARED, words=words, names=names)


RULES = (
    _shared("rust.unsafe_block", ("unsafe",)),
    _shared("rust.shell_command", ("Command",)),
    _shared("rust.tls_verify_off", ("danger_accept_invalid", "SslVerifyMode")),
    _shared("rust.weak_hash", ("md5", "Md5", "sha1", "Sha1")),
    _shared("rust.sql_format", ("format!",)),
    _shared(
        "rust.bind_all_interfaces",
        ("0.0.0.0", "[::]", '"::"', "UNSPECIFIED", "0, 0, 0, 0", "0,0,0,0"),
    ),
    _shared(_CORS_HIGH, ("redentials", "REDENTIALS", "permissive")),
    _shared(_CORS_LOW, ("rigin", "RIGIN", "permissive", "send_wildcard")),
    _shared("rust.cookie_insecure", ("secure", "http_only")),
    _shared("rust.tls_old_version", ("SslVersion", "Protocol::")),
    _shared(
        "rust.weak_cipher",
        ("Cipher", "Des", "Tdes", "Rc2", "Rc4", "Blowfish", "Cast5", "Idea", "ecb::"),
    ),
    _shared("rust.jwt_no_verify", ("insecure_disable", "dangerous_insecure")),
)

_FIRES: dict[str, Callable[[_File, Node, bytes], bool]] = {
    "rust.shell_command": _shell,
    "rust.tls_verify_off": _verify_off,
    "rust.weak_hash": _weak_hash,
    "rust.sql_format": _sql,
    "rust.bind_all_interfaces": _bind,
    "rust.cookie_insecure": _cookie,
    "rust.tls_old_version": _tls_old,
    "rust.weak_cipher": _weak_cipher,
    "rust.jwt_no_verify": _jwt,
}


def _unless(
    fires: Callable[[_File, Node, bytes], bool], f: _File, hit: Node, source: bytes, _r: Resolve
) -> bool:
    """True (dropped) unless the rule's check fires."""
    return not fires(f, hit, source)


def scan(tree: tree_sitter.Tree, source: bytes, budget: Budget) -> list[RawHit]:
    f = _File(tree.root_node, source, budget)  # this file's
    cache: dict[tuple[int, int], int] = {}  # this file's
    cors = partial(_cors_kind, f)
    per_file: dict[str, Exempt] = {i: partial(_unless, c, f) for i, c in _FIRES.items()}
    per_file[_CORS_HIGH] = kind_exempt(cache, cors, 2)
    per_file[_CORS_LOW] = kind_exempt(cache, cors, 1)
    rules = [r._replace(exempt=per_file[r.rule_id]) if r.rule_id in per_file else r for r in RULES]
    return run_rules("rust", tree, source, rules, budget)
