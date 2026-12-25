"""Ruby pattern rules (rule text lives in rules.py).

Calls are matched by method name as written; where a rule needs a receiver, it is read as
written (`Marshal`, `YAML` or `Psych`, `JWT`, `Open3`, `IO`, `Kernel`, `TCPServer`, `OpenSSL::...`,
a leading `::` allowed), so a constant used without its module after `include` (`VERIFY_NONE`)
or an alias is not matched. A value "not written out" holds a local variable or method call,
an instance, class or global variable or an element reference (`params[:id]`, `ENV["X"]`); text
built only from literals and constants is written out. "Built from parts" means a "..."
string, backticks, `%x` or a heredoc with an interpolation (`#{...}`) holding such a value, or
`+`, `%` or `<<` joining one. A heredoc is read as the first heredoc body after its line.
NOT detected: a command, query or code held in a variable or built on an earlier line
(`system(cmd)`, `where(sql)`), `send`/`public_send` and `method(...)` calls, `Kernel.open("|cmd")`,
`YAML.load` and `YAML.load_file` (safe by default since Psych 4, Ruby 3.1; unsafe on older
Ruby), a heredoc with a method called on it (`find_by_sql(<<~SQL.squish)`), `eval` on another
receiver (`redis.eval(script)` is read as another library's method), random numbers used as
secrets (`rand`, `Random.new`; no rule yet), HMAC with MD5 or SHA-1, `Digest::MD5` or
`OpenSSL::Cipher` named without their module, Rails settings outside the code
(`config/*.yml`), cookie flags left out, a VERIFY_NONE chosen in a condition
(`a ? VERIFY_PEER : VERIFY_NONE`), rack-cors origins given as a block, and ERB templates
(`.erb` files are not parsed).
Known false positives: any interpolation of a variable or call counts, also a value already
checked or quoted (`where("id = #{id.to_i}")`, `order("#{column} ASC")` with an allow-listed
column, `execute "... #{table_name}"` in migrations, `class_eval <<~RUBY` that defines methods
from names); every `where`, `order`, `execute`, `query` and the other query methods on any
receiver count; `verify: false` counts in an `ssl:` or `ssl_options:` hash and among the
options of a call that looks like an HTTP client's (a client library receiver such as HTTParty,
or a first argument that is an http(s) URL or named like a URL), also where that call is not
one; a `host:` or `Host:` pair set to "0.0.0.0" counts as a listen address also in a
client's options; a credentials: true setting or an Access-Control-Allow-Credentials: true
header anywhere in the file (also in a comment) makes an any-origin setting the HIGH rule.
The rules share one query (patterns for calls by method name, query methods whose first
argument may be built from parts, calls by receiver constant, backticks, hash pairs and
assignments); each rule takes its own names. Past a file's patterns.FILE_STEPS tree nodes
looked at by these checks, the rest of its checks are not made and are counted as rule_cap.
"""

import re
from collections.abc import Callable
from functools import partial

import tree_sitter

from tervon.engines.codebase.budget import Budget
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

_VALUES = frozenset(
    {
        "identifier",
        "instance_variable",
        "class_variable",
        "global_variable",
        "call",
        "element_reference",
        "yield",
        "super",
    }
)
_JOINS = frozenset({"+", "%", "<<"})
_KEYWORDS = frozenset({"pair", "block_argument", "hash_splat_argument"})  # not positional


class _File(FileSteps):
    """One file's checks (patterns.FileSteps) and whether it allows credentials."""

    def __init__(self, root: Node, source: bytes, budget: Budget) -> None:
        super().__init__(root, source, budget)
        self.credentials: bool | None = None


def _head(node: Node | None, source: bytes, n: int = 200) -> bytes:
    """The node's first `n` bytes (a long receiver is not copied whole)."""
    if node is None:
        return b""
    return source[node.start_byte : min(node.end_byte, node.start_byte + n)]


def _receiver(hit: Node, source: bytes) -> bytes:
    return _head(hit.child_by_field_name("receiver"), source).removeprefix(b"::")


def _method(hit: Node, source: bytes) -> bytes:
    return _head(hit.child_by_field_name("method"), source)


def _arguments(hit: Node, limit: int) -> list[Node]:
    """The call's first `limit` positional arguments (not pairs or `&block`), in one walk of
    at most `limit` + 20 arguments (comments between them are passed over, not counted)."""
    args = hit.child_by_field_name("arguments")
    cursor = args.walk() if args is not None else None
    more = cursor is not None and cursor.goto_first_child()
    out: list[Node] = []
    seen = 0
    while more and cursor is not None and len(out) < limit and seen < limit + 20:
        node = cursor.node
        if node is not None and node.is_named and node.type != "comment":
            seen += 1
            if node.type not in _KEYWORDS:
                out.append(node)
        more = cursor.goto_next_sibling()
    return out


def _unwrap(node: Node | None) -> Node | None:
    while node is not None and node.type == "parenthesized_statements":
        node = node.named_child(0)
    return node


def _plain(node: Node | None, source: bytes) -> bytes | None:
    """A string literal's contents as written (no interpolation or escape inside)."""
    if node is None or node.type != "string":
        return None
    if node.named_child_count == 0:
        return b""
    content = node.named_child(0)
    if node.named_child_count > 1 or content is None or content.type != "string_content":
        return None
    return text(content, source)


def _key(pair: Node, source: bytes) -> bytes:
    """A pair's key as a name: `secure:`, `:secure =>` and `"secure" =>` are all secure."""
    key = pair.child_by_field_name("key")
    if key is not None and key.type == "string":
        return _plain(key, source) or b""
    return _head(key, source).removeprefix(b":").removesuffix(b":")


def _value_in(f: _File, node: Node | None) -> bool:
    """Not written out: a variable, call or element reference inside (unknown past the
    allowance: no)."""
    return holds(f, node, lambda n: n.type in _VALUES) is True


def _heredoc_body(f: _File, start: Node) -> Node | None:
    """The first heredoc body after the line of `start` (a heredoc_beginning), found going down
    from the root."""
    end = f.source.find(b"\n", start.end_byte)
    if end < 0 or b"'" in _head(start, f.source, 64):  # <<~'SQL' holds no interpolation
        return None
    cursor = f.root.walk()
    while f.step():
        node = cursor.node
        if node is None or node.type == "heredoc_body":
            return node
        if cursor.goto_first_child_for_byte(end) is None:
            return None
    return None


_BUILT = frozenset(
    {"string", "subshell", "binary", "heredoc_beginning", "parenthesized_statements"}
)


def _built(f: _File, node: Node | None) -> bool:
    """Built from parts: a string, backticks or heredoc with a value interpolated, or `+`, `%`
    or `<<` joining a value."""
    node = _unwrap(node)
    if node is None:
        return False
    if node.type == "heredoc_beginning":
        node = _heredoc_body(f, node)
    elif node.type == "binary":
        operator = node.child_by_field_name("operator")
        if operator is None or operator.type not in _JOINS:
            return False
    elif node.type not in ("string", "subshell"):
        return False
    return _value_in(f, node)


def _not_written_out(f: _File, node: Node | None) -> bool:
    node = _unwrap(node)
    if node is not None and node.type == "heredoc_beginning":
        return _built(f, node)
    return _value_in(f, node)


def _first(hit: Node) -> Node | None:
    """The first positional argument among the call's first 21 named nodes (comments count)."""
    args = hit.child_by_field_name("arguments")
    for i in range(min(args.named_child_count, 21) if args is not None else 0):
        node = args.named_child(i) if args is not None else None
        if node is not None and node.type not in _KEYWORDS and node.type != "comment":
            return node
    return None


_EVAL_RECEIVERS = frozenset({b"", b"Kernel", b"binding", b"Binding", b"TOPLEVEL_BINDING"})


def _eval(f: _File, hit: Node, source: bytes) -> bool:
    """eval (no receiver, Kernel or a binding: `redis.eval` is a Redis script) or
    instance_eval, class_eval or module_eval on any receiver, of code not written out."""
    if hit.type != "call":
        return False
    if _method(hit, source) == b"eval" and _receiver(hit, source) not in _EVAL_RECEIVERS:
        return False
    return _not_written_out(f, _first(hit))


_SHELL_METHODS = {  # receiver: its methods that run a command
    b"": (b"system", b"exec", b"spawn"),
    b"Kernel": (b"system", b"exec", b"spawn"),
    b"Process": (b"exec", b"spawn"),
    b"IO": (b"popen",),
    b"Open3": (b"capture2", b"capture2e", b"capture3", b"popen2", b"popen2e", b"popen3"),
}


def _shell(f: _File, hit: Node, source: bytes) -> bool:
    """Backticks or %x with a value interpolated, or system, exec, spawn, IO.popen or an Open3
    call whose one command string (after an environment hash) is built from parts."""
    if hit.type == "subshell":
        return _value_in(f, hit)
    name = _method(hit, source)
    if name not in _SHELL_METHODS.get(_receiver(hit, source), ()):
        return False
    args = _arguments(hit, 3)
    if args and args[0].type == "hash":
        args = args[1:]
    if not args or (name != b"popen" and len(args) > 1):
        return False  # a program and its arguments run without a shell
    return _built(f, args[0])


def _marshal(f: _File, hit: Node, source: bytes) -> bool:
    """Marshal.load or restore of data not written out (not Marshal.load(Marshal.dump(x)), the
    deep-copy idiom)."""
    if _method(hit, source) not in (b"load", b"restore"):
        return False
    data = _unwrap(_first(hit))
    if data is not None and data.type == "call" and _method(data, source) == b"dump":
        return _receiver(data, source) != b"Marshal"
    return _not_written_out(f, data)


def _pairs(f: _File, hit: Node) -> list[Node]:
    """The call's keyword pairs, also inside a hash argument (capped and counted)."""
    out: list[Node] = []
    for item in named_items(hit.child_by_field_name("arguments"), f.budget):
        if item.type == "pair":
            out.append(item)
        elif item.type == "hash":
            out += [p for p in named_items(item, f.budget) if p.type == "pair"]
    return out


def _yaml(f: _File, hit: Node, source: bytes) -> bool:
    """YAML (or Psych) unsafe_load or unsafe_load_file of data not written out (plain load is
    safe by default since Psych 4, Ruby 3.1)."""
    if _method(hit, source) not in (b"unsafe_load", b"unsafe_load_file"):
        return False
    return _not_written_out(f, _first(hit))


def _sql(f: _File, hit: Node, source: bytes) -> bool:
    """A query method whose first argument is built from parts (Kernel's exec is the shell
    rule's; sql only on Arel)."""
    query = _first(hit) if hit.type == "call" else None
    if query is None or query.type not in _BUILT:
        return False
    name = _method(hit, source)
    if name == b"exec" and _receiver(hit, source) in (b"", b"Kernel", b"Process"):
        return False
    if _receiver(hit, source) == b"Arel" and name != b"sql":
        return False
    return _built(f, query)


def _verify_none(node: Node | None, source: bytes) -> bool:
    return (
        node is not None
        and node.type == "scope_resolution"
        and _head(node, source).endswith(b"SSL::VERIFY_NONE")
    )


def _false(node: Node | None, source: bytes) -> bool:
    return node is not None and (
        node.type == "false" or (node.type == "integer" and text(node, source) == b"0")
    )


_HTTP_CLIENTS = frozenset(
    {b"HTTParty", b"Faraday", b"Excon", b"RestClient", b"Typhoeus", b"HTTPX", b"HTTP"}
)
_CAMEL = re.compile(rb"([a-z0-9])([A-Z])")
_URL_PART = re.compile(rb"(?:^|_)ur[il]s?(?:_|$)")  # url or uri as a whole part of a name


def _http_call(call: Node | None, source: bytes) -> bool:
    """A call that looks like an HTTP client's: its receiver names a client library, or its
    first argument is an http(s) URL string or a variable or method named like a URL (url or
    uri as a whole snake_case or camelCase part: base_url, endpointUrl, @uri; not curl)."""
    if call is None or call.type != "call":
        return False
    if _HTTP_CLIENTS.intersection(_receiver(call, source).split(b"::")):
        return True
    first = _first(call)
    url = _plain(first, source)
    if url is not None:
        return url.startswith((b"http://", b"https://"))
    if first is not None and first.type == "call":
        first = first.child_by_field_name("method")
    if first is None or first.type not in ("identifier", "instance_variable"):
        return False
    name = _CAMEL.sub(rb"\1_\2", _head(first, source, 64).lstrip(b"@")).lower()
    return _URL_PART.search(name) is not None


def _verify_pair(pair: Node, source: bytes) -> bool:
    """`verify: false` counts inside an `ssl:` or `ssl_options:` hash (Faraday) or among an
    HTTP client call's arguments (HTTParty); in any other hash or call it is not TLS."""
    parent = pair.parent
    if parent is not None and parent.type == "hash":
        holder = parent.parent
        if holder is not None and holder.type == "pair":
            return _key(holder, source) in (b"ssl", b"ssl_options")
        parent = holder
    return (
        parent is not None and parent.type == "argument_list" and _http_call(parent.parent, source)
    )


def _verify_off(f: _File, hit: Node, source: bytes) -> bool:
    """OpenSSL::SSL::VERIFY_NONE given to a verify setting (pair or assignment) or assigned
    over VERIFY_PEER; verify_ssl, ssl_verify_peer, ssl_verifypeer or ssl_verifyhost set to
    false or 0, verify_mode set to 0; `verify: false` in TLS options (_verify_pair) and
    `x.ssl.verify = false`."""
    field = {"pair": "value", "assignment": "right"}.get(hit.type)
    if field is None:
        return False
    value = hit.child_by_field_name(field)
    if _verify_none(value, source):
        return True
    if not _false(value, source):
        return False
    if hit.type == "pair":
        key = _key(hit, source)
        if key == b"verify_mode":
            return value is not None and value.type == "integer"
        return key != b"verify" or _verify_pair(hit, source)
    left = hit.child_by_field_name("left")
    if left is not None and left.type == "call" and _method(left, source) == b"verify":
        receiver = _receiver(left, source)
        return receiver == b"ssl" or receiver.endswith(b".ssl")
    if left is not None and left.type == "element_reference":
        index = left.named_child(1)
        return (_plain(index, source) or _head(index, source).removeprefix(b":")) != b"verify"
    return True


_WEAK_DIGESTS = {b"Digest::MD5", b"Digest::SHA1", b"OpenSSL::Digest::MD5", b"OpenSSL::Digest::SHA1"}


def _weak_hash(f: _File, hit: Node, source: bytes) -> bool:
    """Digest::MD5 or SHA1 (also under OpenSSL::), or OpenSSL::Digest.new, digest or hexdigest
    of 'md5' or 'sha1'."""
    if hit.type != "call":
        return False
    receiver = _receiver(hit, source)
    if receiver in _WEAK_DIGESTS:
        return True
    if _method(hit, source) not in (b"new", b"digest", b"hexdigest", b"base64digest"):
        return False
    name = _plain(_first(hit), source)
    return receiver == b"OpenSSL::Digest" and (name or b"").lower() in (b"md5", b"sha1")


_ACAO = b"access-control-allow-origin"
# One class after the separator, so a long run of spaces is read once (linear).
_CREDENTIALS = re.compile(rb"credentials['\"]?\]?\s*(?::|,|=>|=)[\s'\"]*true", re.IGNORECASE)


def _star(node: Node | None, source: bytes) -> bool:
    return _plain(node, source) == b"*" or (
        node is not None and node.type == "regex" and text(node, source) == b"/.*/"
    )


def _cors_kind(f: _File, hit: Node, source: bytes) -> int:
    """0: not any origin; 1: rack-cors `origins '*'` (or /.*/), or an
    Access-Control-Allow-Origin header set to "*" (set_header, add_header, a hash pair or an
    element assignment); 2: the same in a file that allows credentials."""
    if hit.type == "call":
        name = _method(hit, source)
        args = _arguments(hit, 20 if name == b"origins" else 2)
        if name == b"origins":
            star = any(_star(a, source) for a in args)
        else:
            star = len(args) == 2 and (_plain(args[0], source) or b"").lower() == _ACAO
            star = star and _star(args[1], source)
    else:
        value = hit.child_by_field_name("value" if hit.type == "pair" else "right")
        star = _star(value, source)
    if not star:
        return 0
    if f.credentials is None:
        f.credentials = _CREDENTIALS.search(source) is not None
    return 2 if f.credentials else 1


def _ancestor(f: _File, hit: Node, types: frozenset[str]) -> Node | None:
    """The nearest ancestor of one of `types`, found going down from the root."""
    found: Node | None = None
    node: Node | None = f.root
    while node is not None and node != hit:
        if not f.step():
            return None
        if node.type in types:
            found = node
        node = node.child_with_descendant(hit)
    return found


_STATEMENTS = frozenset({"call", "assignment"})


def _cookie(f: _File, hit: Node, source: bytes) -> bool:
    """A secure or httponly pair set to false (or 0) in a call or assignment whose text before
    it names a cookie or session (`cookies[:id] = {...}`, set_cookie, session_store,
    Rack::Session::Cookie)."""
    if hit.type != "pair" or not _false(hit.child_by_field_name("value"), source):
        return False
    statement = _ancestor(f, hit, _STATEMENTS)
    if statement is None:
        return False
    before = source[statement.start_byte : min(hit.start_byte, statement.start_byte + 1000)]
    return b"cookie" in before.lower() or b"session" in before.lower()


_OLD_TLS = {
    b"TLSv1",
    b"TLSv1_1",
    b"SSLv2",
    b"SSLv3",
    b"TLS1",
    b"TLS1_1",
    b"SSL2",
    b"SSL3",
    b"TLS1_VERSION",
    b"TLS1_1_VERSION",
    b"SSL2_VERSION",
    b"SSL3_VERSION",
}
_OLD_TLS |= {
    v + side
    for v in (b"TLSv1", b"TLSv1_1", b"SSLv2", b"SSLv3")
    for side in (b"_client", b"_server")
}


def _old(node: Node | None, source: bytes) -> bool:
    """A symbol, string or (OpenSSL::SSL::) constant naming SSL 2 or 3 or TLS 1.0 or 1.1."""
    if node is None:
        return False
    if node.type == "string":
        name = _plain(node, source) or b""
    else:
        name = _head(node, source).removeprefix(b":").rpartition(b"::")[2]
    return name in _OLD_TLS


def _tls_old(f: _File, hit: Node, source: bytes) -> bool:
    """ssl_version, min_version or max_version (or a version pair) set to an old version, or
    an SSLContext made with one."""
    if hit.type == "call":
        return _method(hit, source) == b"new" and _old(_first(hit), source)
    field = {"pair": "value", "assignment": "right"}.get(hit.type)
    return field is not None and _old(hit.child_by_field_name(field), source)


_WEAK_METHOD = re.compile(rb"(?:des|desx|rc2|rc4|bf|blowfish|cast5|idea|seed)(?:-|$)")
_WEAK_CLASSES = {b"DES", b"RC2", b"RC4", b"BF", b"CAST5", b"IDEA", b"SEED"}


def _weak_cipher(f: _File, hit: Node, source: bytes) -> bool:
    """OpenSSL::Cipher.new with a weak or ECB method, a weak OpenSSL::Cipher:: class, or
    an OpenSSL::Cipher:: class made with :ECB."""
    if hit.type != "call" or _method(hit, source) != b"new":
        return False
    receiver = _receiver(hit, source).removeprefix(b"OpenSSL::")
    if receiver == b"Cipher":
        method = (_plain(_first(hit), source) or b"").lower()
        return _WEAK_METHOD.match(method) is not None or method.endswith(b"-ecb")
    if not receiver.startswith(b"Cipher::"):
        return False
    if receiver.removeprefix(b"Cipher::") in _WEAK_CLASSES:
        return True
    return any(
        _head(a, source).lower() in (b":ecb", b'"ecb"', b"'ecb'") for a in _arguments(hit, 3)
    )


_ANY = {b"0.0.0.0", b"::", b"[::]"}
_ANY_URI = re.compile(rb"[a-z]+://(?:0\.0\.0\.0|\[::\])(?:[:/?]|$)")


def _bind(f: _File, hit: Node, source: bytes) -> bool:
    """Sinatra `set :bind`, Puma `bind` or a socket's bind, TCPServer.new or open, or a Host,
    host, BindAddress or bind pair, given 0.0.0.0 or :: (or a scheme://0.0.0.0: address)."""
    if hit.type == "pair":
        return _plain(hit.child_by_field_name("value"), source) in _ANY
    if hit.type != "call":
        return False
    name = _method(hit, source)
    args = _arguments(hit, 2)
    if name == b"set":
        return (
            len(args) == 2 and text(args[0], source) == b":bind" and _plain(args[1], source) in _ANY
        )
    address = _plain(next(iter(args), None), source)
    if address is None:
        return False
    if name == b"bind":
        return address in _ANY or _ANY_URI.match(address.lower()) is not None
    return name in (b"new", b"open") and address in _ANY  # TCPServer's


def _none_in(node: Node | None, f: _File, source: bytes) -> bool:
    """A string "none" (any case), alone or in an array."""
    items = named_items(node, f.budget) if node is not None and node.type == "array" else [node]
    return any((_plain(i, source) or b"").lower() == b"none" for i in items)


def _jwt(f: _File, hit: Node, source: bytes) -> bool:
    """ruby-jwt JWT.decode with verify false (third argument) or an algorithm 'none', or
    JWT.encode with 'none'."""
    if hit.type != "call" or _receiver(hit, source) != b"JWT":
        return False
    args = _arguments(hit, 3)
    if _method(hit, source) == b"encode":
        return len(args) == 3 and (_plain(args[2], source) or b"").lower() == b"none"
    if len(args) == 3 and args[2].type == "false":
        return True
    return any(
        _key(p, source) in (b"algorithm", b"algorithms")
        and _none_in(p.child_by_field_name("value"), f, source)
        for p in _pairs(f, hit)
    )


def _quoted(names: str) -> str:
    return " ".join(f'"{n}"' for n in names.split())


def _symbols(names: str) -> str:
    """The names as keys or targets: `name:`, `:name =>` and `"name" =>` (or `x[:name]`)."""
    return " ".join(f"{n} :{n}" for n in names.split())


_CORS_HIGH = "rb.cors_any_origin_credentials"
_CORS_LOW = "rb.cors_any_origin"
_HEADER = "Access-Control-Allow-Origin access-control-allow-origin"
_SQL = "where not rewhere having order reorder group joins from select pluck find_by"
_SQL += " find_by_sql count_by_sql exists? update_all delete_all execute exec_query exec_update"
_SQL += " exec_delete exec_insert exec query select_all select_one select_value select_values"
_SQL += " select_rows"
_QUERY_ONLY = " ".join(n for n in _SQL.split() if n != "exec")  # exec is also Kernel's
_VERIFY = "verify verify_ssl ssl_verify_peer ssl_verifypeer ssl_verifyhost verify_mode"
_VERSIONS = "ssl_version min_version max_version"
_CIPHERS = "Cipher DES RC2 RC4 BF CAST5 IDEA SEED AES AES128 AES192 AES256"
# Rule id: (call method names, call receiver constants, hash pair keys, assignment targets) it
# takes from the shared query below. Each rule's check tells the kinds apart by the hit's node
# type and, for calls, checks the method and receiver.
_NAMES: dict[str, tuple[str, str, str, str]] = {
    "rb.eval": ("eval instance_eval class_eval module_eval", "", "", ""),
    "rb.shell_interpolation": ("system exec spawn", "Open3 IO", "", ""),
    "rb.marshal_load": ("", "Marshal", "", ""),
    "rb.yaml_unsafe_load": ("", "YAML Psych", "", ""),
    "rb.sql_interpolation": (_SQL, "Arel", "", ""),
    "rb.tls_verify_off": ("", "", _symbols(_VERIFY), _symbols(_VERIFY) + " VERIFY_PEER"),
    "rb.weak_hash": ("", "MD5 SHA1 Digest", "", ""),
    _CORS_HIGH: ("origins set_header add_header", "", _HEADER, _HEADER),
    _CORS_LOW: ("origins set_header add_header", "", _HEADER, _HEADER),
    "rb.cookie_insecure": ("", "", _symbols("secure httponly"), ""),
    "rb.tls_old_version": ("", "SSLContext", _symbols(f"{_VERSIONS} version"), _VERSIONS),
    "rb.weak_cipher": ("", _CIPHERS, "", ""),
    "rb.bind_all_interfaces": ("set bind", "TCPServer", _symbols("Host host BindAddress bind"), ""),
    "rb.jwt_no_verify": ("", "JWT", "", ""),
}


def _all(kind: int, leave_out: str = "") -> str:
    names = {n for v in _NAMES.values() for n in v[kind].split()} - set(leave_out.split())
    return _quoted(" ".join(sorted(names)))


_TARGETS = (
    "[(call method: (identifier) @n) (scope_resolution name: (constant) @n)"
    " (element_reference [(string (string_content) @n) (simple_symbol) @n])]"
)
# One walk of six patterns for every rule (a backtick or %x subshell has no name: ""). The query
# methods come only with a first argument that may be built from parts (most calls of them are
# not, and checking each one cost more than this pattern); exec, also Kernel's, comes in both.
_SHARED = "\n".join(
    (
        f"(call method: (identifier) @n (#any-of? @n {_all(0, _QUERY_ONLY)})) @hit",
        "(call method: (identifier) @n arguments: (argument_list . [(string (interpolation))"
        " (binary) (heredoc_beginning) (parenthesized_statements)])"
        f" (#any-of? @n {_quoted(_SQL)})) @hit",
        "(call receiver: [(constant) @n (scope_resolution name: (constant) @n)]"
        f" (#any-of? @n {_all(1)})) @hit",
        "(subshell) @hit",
        "(pair key: [(hash_key_symbol) @n (simple_symbol) @n (string (string_content) @n)]"
        f" (#any-of? @n {_all(2)})) @hit",
        f"(assignment left: {_TARGETS} (#any-of? @n {_all(3)})) @hit",
    )
)


def _shared(rule_id: str, words: tuple[str, ...]) -> PatternRule:
    names = frozenset(n for kind in _NAMES[rule_id] for n in kind.split())
    if rule_id == "rb.shell_interpolation":
        names |= {""}  # the subshell pattern
    return PatternRule(rule_id, "ruby", _SHARED, words=words, names=names)


_SQL_WORDS = tuple(
    "where not having order group joins from select pluck find_by exists update_all delete_all"
    " exec query sql".split()
)
RULES = (
    _shared("rb.eval", ("eval",)),
    _shared("rb.shell_interpolation", ("system", "exec", "spawn", "popen", "Open3", "`", "%x")),
    _shared("rb.marshal_load", ("Marshal",)),
    _shared("rb.yaml_unsafe_load", ("YAML", "Psych")),
    _shared("rb.sql_interpolation", _SQL_WORDS),
    _shared("rb.tls_verify_off", ("verify", "VERIFY_")),
    _shared("rb.weak_hash", ("MD5", "SHA1", "md5", "sha1", "Md5", "Sha1")),
    _shared(_CORS_HIGH, ("redentials", "REDENTIALS")),
    _shared(_CORS_LOW, ("origins", "ccess-", "CCESS-")),
    _shared("rb.cookie_insecure", ("secure", "httponly")),
    _shared("rb.tls_old_version", ("version", "SSLContext")),
    _shared("rb.weak_cipher", ("Cipher",)),
    _shared("rb.bind_all_interfaces", ("0.0.0.0", "[::]", "'::'", '"::"')),
    _shared("rb.jwt_no_verify", ("JWT",)),
)

_FIRES: dict[str, Callable[[_File, Node, bytes], bool]] = {
    "rb.eval": _eval,
    "rb.shell_interpolation": _shell,
    "rb.marshal_load": _marshal,
    "rb.yaml_unsafe_load": _yaml,
    "rb.sql_interpolation": _sql,
    "rb.tls_verify_off": _verify_off,
    "rb.weak_hash": _weak_hash,
    "rb.cookie_insecure": _cookie,
    "rb.tls_old_version": _tls_old,
    "rb.weak_cipher": _weak_cipher,
    "rb.bind_all_interfaces": _bind,
    "rb.jwt_no_verify": _jwt,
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
    return run_rules("ruby", tree, source, rules, budget)
