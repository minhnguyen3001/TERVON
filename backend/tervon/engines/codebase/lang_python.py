"""Python pattern rules (rule text lives in rules.py).

A call is matched by the last part of its name in the query, then by its full name in Python,
with the file's imports resolved: `import x.y as z`, `from x import name` and
`from x import name as alias`. NOT detected: an imported function renamed with `as` (its new
name is not looked for), `from x import *`, relative imports (`from .m import n`), indirect
calls (`f = os.system; f(x)`, getattr), names rebound after import, a query or command built on
an earlier line, `shell=True` given before the command, `hashlib.new("md5")`, `verify = False`
set on a session, debug mode turned on outside a run(...) call (`app.debug = True`) (the
synthetic evaluation, scripts/eval_codebase.py, measures some of these shapes as misses).
Network, TLS, cipher, cookie and token rules read only values written out in the call or
assignment. NOT detected: settings left at a library default (`CORS(app)`), origins in nested
flask-cors `resources={...: {"origins": "*"}}` dicts, lists inside lists, a host, origin or
version held in a variable, `from jwt import decode` (only `jwt.decode` is matched), random
calls in a function whose name has no whole secret word (`tokenize` is not `token`). PyJWT's
old `verify=False` is reported as py.tls_verify_off (the existing verify=False rule), not as
py.jwt_no_verify. Known false positives: a CORS call with origins "*" and credentials on is
reported even where a proxy or a later setting overrides it; any `bind(("0.0.0.0", ...))`.
"""

from collections.abc import Callable
from functools import partial

import tree_sitter

from tervon.engines.codebase.budget import Budget, SkipReason
from tervon.engines.codebase.patterns import (
    Exempt,
    Node,
    PatternRule,
    Resolve,
    Resolver,
    dotted,
    full_name,
    kind_exempt,
    named_items,
    run_rules,
    secret_name,
    text,
)
from tervon.engines.codebase.secrets import RawHit


def _call(names: str, args: str = "") -> str:
    """Calls whose last name part is one of `names`; the callee is captured for `calls`."""
    quoted = " ".join(f'"{n}"' for n in names.split())
    return (
        "(call function: [(identifier) @name @n (attribute attribute: (identifier) @name @n)]"
        " @callee"
        f" {args} (#any-of? @name {quoted})) @hit"
    )


def _keyword_call(keyword: str, value: str, method: str = "") -> str:
    """Calls (to a method named `method`, if given) with `keyword=<value>` among their args."""
    function = "function: (attribute attribute: (identifier) @m) " if method else ""
    check = f' (#eq? @m "{method}")' if method else ""
    return (
        f"(call {function}arguments: (argument_list (keyword_argument name: (identifier) @k"
        f' value: ({value}))) (#eq? @k "{keyword}"){check}) @hit'
    )


_FIRST = "arguments: (argument_list . (_) @nonliteral)"
_SQL_METHODS = '"execute" "executemany" "executescript"'
_SQL = (
    "(call function: (attribute attribute: (identifier) @m) arguments: (argument_list ."
    ' [(binary_operator operator: ["+" "%"]) (string (interpolation))] @nonliteral)'
    f" (#any-of? @m {_SQL_METHODS})) @hit\n"
    "(call function: (attribute attribute: (identifier) @m) arguments: (argument_list ."
    " (call function: (attribute attribute: (identifier) @f)) @nonliteral)"
    f' (#any-of? @m {_SQL_METHODS}) (#eq? @f "format")) @hit'
)
_SAFE_LOADERS = {f"yaml.{n}" for n in ("SafeLoader", "CSafeLoader", "BaseLoader")}


def _argument(hit: Node, source: bytes, keyword: str, position: int) -> Node | None:
    """The call's argument given as `keyword=` or at `position` (0-based), if any."""
    args = hit.child_by_field_name("arguments")
    named = [a for a in (args.named_children if args else ()) if a.type != "comment"]
    for arg in named:
        if arg.type == "keyword_argument" and dotted(source, arg.child_by_field_name("name")) == (
            keyword
        ):
            return arg.child_by_field_name("value")
    positional = [a for a in named if a.type != "keyword_argument"]
    return positional[position] if position < len(positional) else None


def _safe_loader(hit: Node, source: bytes, resolve: Resolve) -> bool:
    callee = full_name(source, hit.child_by_field_name("function"), resolve)
    loader = _argument(hit, source, "Loader", 1)
    return "unsafe" not in callee and full_name(source, loader, resolve) in _SAFE_LOADERS


def _not_for_security(hit: Node, source: bytes, _resolve: Resolve) -> bool:
    flag = _argument(hit, source, "usedforsecurity", 99)
    return flag is not None and flag.type == "false"


def _by_name(
    rule_id: str,
    calls: set[str] | frozenset[str],
    exempt: Callable[[Node, bytes, Resolve], bool] | None = None,
    words: tuple[str, ...] = (),
) -> PatternRule:
    """A call rule on its group's shared query (_SHARED), taking the names _NAMES gives it."""
    group = 0 if rule_id in _NAMES[0] else 1
    names = _NAMES[group][rule_id].split()
    words = words or tuple(names)
    shared = _SHARED[group]
    return PatternRule(
        rule_id, "python", shared, frozenset(calls), exempt, words, names=frozenset(names)
    )


def _string(value: str) -> str:
    """A plain string whose whole text is one of the space-separated `value`s (as @s)."""
    quoted = " ".join(f'"{v}"' for v in value.split())
    return f"(string (string_content) @s (#any-of? @s {quoted}))"


_ANY_HOST = _string("0.0.0.0 ::")
_BIND = "\n".join(
    (
        "(call arguments: (argument_list (keyword_argument name: (identifier) @k value:"
        f' {_ANY_HOST}) (#eq? @k "host"))) @hit',
        "(call function: (attribute attribute: (identifier) @m) arguments: (argument_list ."
        f' (tuple . {_ANY_HOST})) (#eq? @m "bind")) @hit',
    )
)
_CORS_CALLS = '"CORS" "cross_origin" "add_middleware" "Middleware"'
_CORS_CALL = (
    "(call function: [(identifier) @n (attribute attribute: (identifier) @n)] arguments:"
    f" (argument_list) (#any-of? @n {_CORS_CALLS})) @hit"
)
_ACAO = '"^[Aa]ccess-[Cc]ontrol-[Aa]llow-[Oo]rigin$"'
_CORS_ALONE = "\n".join(
    (
        _CORS_CALL,
        "(assignment left: (subscript value: (attribute attribute: (identifier) @h) subscript:"
        f' (string (string_content) @k)) right: {_string("*")} (#eq? @h "headers")'
        f" (#match? @k {_ACAO})) @hit",
        "(assignment left: (identifier) @n right: (true)"
        ' (#any-of? @n "CORS_ALLOW_ALL_ORIGINS" "CORS_ORIGIN_ALLOW_ALL")) @hit',
    )
)
_ORIGIN_KEYS = {b"origins", b"allow_origins"}
_CREDENTIAL_KEYS = {b"supports_credentials", b"allow_credentials"}


def _star(node: Node | None, source: bytes, budget: Budget) -> bool:
    """`"*"`, or a list or tuple with a `"*"` item (one level: nested lists are not read)."""
    if node is not None and node.type in ("list", "tuple"):
        return any(_star_string(item, source) for item in named_items(node, budget))
    return _star_string(node, source)


def _star_string(node: Node | None, source: bytes) -> bool:
    return node is not None and node.type == "string" and text(node, source) in (b'"*"', b"'*'")


def _cors_kind(budget: Budget, hit: Node, source: bytes) -> int:
    """0: no origin of "*"; 1: "*" alone; 2: "*" with credentials on in the same call. A
    header or settings assignment is "*" alone."""
    if hit.type != "call":
        return 1
    star = credentials = False
    for arg in named_items(hit.child_by_field_name("arguments"), budget):
        if arg.type != "keyword_argument":
            continue
        name = text(arg.child_by_field_name("name") or arg, source)
        value = arg.child_by_field_name("value")
        star = star or (name in _ORIGIN_KEYS and _star(value, source, budget))
        credentials = credentials or (
            name in _CREDENTIAL_KEYS and value is not None and value.type == "true"
        )
    return 0 if not star else 2 if credentials else 1


_OLD_TLS = '"PROTOCOL_SSLv2" "PROTOCOL_SSLv3" "PROTOCOL_TLSv1" "PROTOCOL_TLSv1_1"'
_OLD_TLS += ' "SSLv2_METHOD" "SSLv3_METHOD" "TLSv1_METHOD" "TLSv1_1_METHOD"'
_TLS_OLD = "\n".join(
    (
        f"(attribute attribute: (identifier) @a (#any-of? @a {_OLD_TLS})) @hit",
        "(attribute object: (attribute attribute: (identifier) @o) attribute: (identifier) @a"
        ' (#eq? @o "TLSVersion") (#any-of? @a "SSLv3" "TLSv1" "TLSv1_1")) @hit',
    )
)
_PYCRYPTO = ("Crypto.Cipher", "Cryptodome.Cipher")
_WEAK_CIPHERS = {
    f"{p}.{c}.new" for p in _PYCRYPTO for c in ("DES", "DES3", "ARC2", "ARC4", "Blowfish", "CAST")
}
_WEAK_CIPHERS |= {f"{p}.{c}.MODE_ECB" for p in _PYCRYPTO for c in ("AES", "DES", "DES3", "ARC2")}
_WEAK_CIPHERS |= {f"{p}.{c}.MODE_ECB" for p in _PYCRYPTO for c in ("Blowfish", "CAST")}
_WEAK_CIPHERS |= {
    f"cryptography.hazmat.{p}.ciphers.algorithms.{c}"
    for p in ("primitives", "decrepit")
    for c in ("TripleDES", "ARC4", "Blowfish", "CAST5", "IDEA", "SEED")
}
_WEAK_CIPHERS.add("cryptography.hazmat.primitives.ciphers.modes.ECB")
_CIPHER_NAMES = "new TripleDES ARC4 Blowfish CAST5 IDEA SEED ECB"
_MODE_ECB = '(attribute attribute: (identifier) @name @n (#eq? @name "MODE_ECB")) @hit @callee'
_COOKIE_NAMES = '"SESSION_COOKIE_SECURE" "SESSION_COOKIE_HTTPONLY" "CSRF_COOKIE_SECURE"'
_COOKIE_NAMES += ' "REMEMBER_COOKIE_SECURE" "REMEMBER_COOKIE_HTTPONLY"'
_COOKIE = "\n".join(
    (
        "(call function: [(identifier) @m (attribute attribute: (identifier) @m)] arguments:"
        " (argument_list (keyword_argument name: (identifier) @k value: (false)))"
        ' (#eq? @m "set_cookie") (#any-of? @k "secure" "httponly")) @hit',
        f"(assignment left: (identifier) @k right: (false) (#any-of? @k {_COOKIE_NAMES})) @hit",
        "(assignment left: (subscript subscript: (string (string_content) @k)) right: (false)"
        f" (#any-of? @k {_COOKIE_NAMES})) @hit",
        "(keyword_argument name: (identifier) @k value: (false)"
        f" (#any-of? @k {_COOKIE_NAMES})) @hit",
    )
)
_JWT_CALLEE = "function: (attribute attribute: (identifier) @name) @callee"
_JWT = "\n".join(
    (
        f"(call {_JWT_CALLEE} arguments: (argument_list (keyword_argument name: (identifier) @k"
        " value: (dictionary (pair key: (string (string_content) @s) value: (false)))))"
        ' (#eq? @name "decode") (#eq? @k "options") (#eq? @s "verify_signature")) @hit',
        f"(call {_JWT_CALLEE} arguments: (argument_list (keyword_argument name: (identifier) @k"
        ' value: (list (string (string_content) @s)))) (#eq? @name "decode")'
        ' (#eq? @k "algorithms") (#eq? @s "none")) @hit',
    )
)
_RANDOM_ID = "py.insecure_random"  # its exempt check is bound to each file's tree in scan
_RANDOM_NAMES = "random randint randrange choice choices getrandbits sample uniform randbytes"
_WALK = 2000  # tree levels looked at for an enclosing function's name


def _outside_secret_function(
    root: Node, budget: Budget, hit: Node, source: bytes, _resolve: Resolve
) -> bool:
    """Drops a random.* call unless an enclosing def is named like a token, secret, password,
    nonce, salt or API key. Found going down from the root (Node.parent walks from the root
    each time)."""
    node: Node | None = root
    for _ in range(_WALK):
        if node is None or node == hit:
            return True
        if node.type == "function_definition":
            name = node.child_by_field_name("name")
            if name is not None and secret_name(text(name, source)):
                return False
        node = node.child_with_descendant(hit)
    budget.skip(SkipReason.RULE_CAP)  # nested past the walk: not reported, counted
    return True


_CORS_HIGH = "py.cors_any_origin_credentials"
_CORS_LOW = "py.cors_any_origin"
_PICKLE = {
    f"{m}.{f}" for m in ("pickle", "cPickle", "_pickle", "marshal") for f in ("load", "loads")
}
_YAML = {"yaml.load", "yaml.load_all", "yaml.unsafe_load", "yaml.unsafe_load_all"}
# The call rules in two groups (calls checked on their first argument, and the rest), each one
# shared query: one walk of one pattern for all their names instead of one pattern per rule.
# Each rule takes only its own names, so it finds what its own query would.
_NAMES = (
    {"py.eval_exec": "eval exec", "py.os_system": "system popen", "py.pickle_load": "load loads"},
    {
        "py.yaml_unsafe_load": "load load_all unsafe_load unsafe_load_all",
        "py.weak_hash": "md5 sha1",
        "py.tempfile_mktemp": "mktemp",
        "py.weak_cipher": f"{_CIPHER_NAMES} MODE_ECB",
        _RANDOM_ID: _RANDOM_NAMES,
    },
)
_SHARED = (
    _call(" ".join(_NAMES[0].values()), _FIRST),
    _call(" ".join(n for n in _NAMES[1].values()).replace(" MODE_ECB", "")) + "\n" + _MODE_ECB,
)
RULES = (
    _by_name("py.eval_exec", {"eval", "exec", "builtins.eval", "builtins.exec"}),
    _by_name("py.os_system", {"os.system", "os.popen"}),
    PatternRule(
        "py.subprocess_shell",
        "python",
        "(call arguments: (argument_list . (_) @nonliteral (keyword_argument name: (identifier) @k"
        ' value: (true))) (#eq? @k "shell")) @hit',
        words=("shell",),
    ),
    _by_name("py.pickle_load", _PICKLE),
    _by_name("py.yaml_unsafe_load", _YAML, _safe_loader),
    PatternRule("py.sql_concat", "python", _SQL, words=("execute",)),
    _by_name("py.weak_hash", {"hashlib.md5", "hashlib.sha1"}, _not_for_security),
    PatternRule("py.tls_verify_off", "python", _keyword_call("verify", "false"), words=("verify",)),
    PatternRule(
        "py.flask_debug", "python", _keyword_call("debug", "true", "run"), words=("debug",)
    ),
    _by_name("py.tempfile_mktemp", {"tempfile.mktemp"}),
    PatternRule("py.bind_all_interfaces", "python", _BIND, words=("0.0.0.0", "'::'", '"::"')),
    PatternRule(_CORS_HIGH, "python", _CORS_CALL, words=("_credentials",)),
    PatternRule(
        _CORS_LOW, "python", _CORS_ALONE, words=("CORS", "cross_origin", "ccess-", "ALLOW_ALL")
    ),
    PatternRule(
        "py.tls_old_version", "python", _TLS_OLD, words=("PROTOCOL_", "_METHOD", "TLSVersion")
    ),
    _by_name("py.weak_cipher", _WEAK_CIPHERS, words=("Crypto", "cryptography")),
    PatternRule(
        "py.cookie_insecure", "python", _COOKIE, words=("secure", "httponly", "SECURE", "HTTPONLY")
    ),
    PatternRule(
        "py.jwt_no_verify",
        "python",
        _JWT,
        frozenset({"jwt.decode", "jose.jwt.decode"}),
        words=("verify_signature", "none"),
    ),
    _by_name(_RANDOM_ID, {f"random.{n}" for n in _RANDOM_NAMES.split()}, words=("random",)),
)

_IMPORTS = (
    "(import_statement name: (aliased_import name: (dotted_name) @module alias: (identifier)"
    " @alias))\n"
    "(import_from_statement module_name: (dotted_name) @module name: (dotted_name) @name)\n"
    "(import_from_statement module_name: (dotted_name) @module name: (aliased_import name:"
    " (dotted_name) @name alias: (identifier) @alias))"
)


def _aliases(matches: list[dict[str, list[Node]]], source: bytes) -> Resolve:
    """Maps a dotted name through the file's imports; a plain `import x` needs no entry."""
    aliases: dict[str, str] = {}
    for caps in matches:
        module = dotted(source, caps["module"][0])
        if "name" in caps:
            name = dotted(source, caps["name"][0])
            module = f"{module}.{name}" if module and name else ""
        local = dotted(source, (caps.get("alias") or caps["name"])[0])
        if module and local and "." not in local:
            aliases[local] = module

    def resolve(name: str) -> str:
        head, dot, rest = name.partition(".")
        return aliases.get(head, head) + dot + rest

    return resolve


def scan(tree: tree_sitter.Tree, source: bytes, budget: Budget) -> list[RawHit]:
    cors = partial(_cors_kind, budget)
    cache: dict[tuple[int, int], int] = {}  # this file's
    per_file: dict[str, Exempt] = {  # exempt checks bound to this file's tree and budget
        _RANDOM_ID: partial(_outside_secret_function, tree.root_node, budget),
        _CORS_HIGH: kind_exempt(cache, cors, 2),
        _CORS_LOW: kind_exempt(cache, cors, 1),
    }
    rules = [r._replace(exempt=per_file[r.rule_id]) if r.rule_id in per_file else r for r in RULES]
    return run_rules("python", tree, source, rules, budget, Resolver(_IMPORTS, _aliases))
