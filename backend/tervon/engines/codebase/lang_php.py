"""PHP pattern rules (rule text lives in rules.py).

The grammar is PHP mixed with HTML (`<?php ... ?>` blocks in a page). Functions are matched by
name as written in lower case, unqualified or with a leading `\\` only (`\\exec`, not
`\\App\\exec`); `use function` lines are not read. A value "not written out" holds a variable
(`$x`, also inside a "..." string or heredoc) or a function or method call; text built only from
string literals and constants (`__DIR__ . '/a.php'`) is written out. Arguments are taken by
position (a named argument counts at its place).
NOT detected: function names in another case (`EXEC(...)`), calls through a variable (`$f($x)`),
call_user_func, a command, query, path or setting held in a variable or built on an earlier line
(`$db->query($sql)`), assert or preg_replace /e on strings, shells started by pcntl_exec or the
mail() fifth argument, md5 or sha1 on a value whose name does not start with pass (`md5($pwd)`,
`md5($secret)`), hash_hmac, crypt, random numbers outside a function or assignment named like a
token, secret, password, nonce, salt or API key, CURLOPT_SSLVERSION or a crypto method given as
a variable, mcrypt modes other than ECB, cookie flags left out (PHP's default is off), framework
settings (Laravel config/cors.php `allowed_origins`, Symfony YAML), an
Access-Control-Allow-Origin value built from the request (`$_SERVER['HTTP_ORIGIN']`), listen
addresses given to framework servers (ReactPHP, Swoole), and JSON Web Token checks (no common
PHP library accepts the `none` algorithm through a written-out setting).
Known false positives: any variable or call counts (`exec(escapeshellcmd($c))`, `include
$config['dir'] . '/x.php'`, a table name from a property in a query), every `->query`, `->exec`,
`->multi_query` and `->real_query` call on any receiver counts, `'verify' => false` in any array
counts (Guzzle's option name), and an Access-Control-Allow-Credentials: true header anywhere in
the file (also in a comment) makes an any-origin header the HIGH rule; a random call in an
assignment such as `$tokenCount = rand()` counts (token is a whole part of the name). The call
rules share one query (one pattern for all their names); each rule takes its own names. Past a
file's FILE_STEPS tree nodes looked at by these checks, the rest of its checks are not made and
are counted as rule_cap.
"""

import re
from collections.abc import Callable
from functools import partial

import tree_sitter

from tervon.engines.codebase.budget import Budget, SkipReason
from tervon.engines.codebase.patterns import (
    Exempt,
    Node,
    PatternRule,
    Resolve,
    kind_exempt,
    named_items,
    run_rules,
    secret_name,
    text,
)
from tervon.engines.codebase.secrets import RawHit

FILE_STEPS = 50_000  # tree nodes the checks below look at per file; the rest counted as rule_cap
_VARIABLES = frozenset({"variable_name", "dynamic_variable_name"})
_VALUES = _VARIABLES | {
    "function_call_expression",
    "member_call_expression",
    "nullsafe_member_call_expression",
    "scoped_call_expression",
}
_LITERALS = frozenset({"string", "nowdoc"})  # quoted '...' and nowdoc text hold no value
_GLOBAL = '"^\\\\\\\\[a-z_0-9]+$"'  # `\exec`: a qualified name with no namespace part


def _quoted(names: str) -> str:
    return " ".join(f'"{n}"' for n in names.split())


def _call(names: str) -> str:
    """Calls of the global functions `names` (unqualified or `\\name`)."""
    return (
        "(function_call_expression function: [(name) @n (qualified_name (name) @n) @q]"
        f" arguments: (arguments) (#match? @q {_GLOBAL}) (#any-of? @n {_quoted(names)})) @hit"
    )


def _method(names: str) -> str:
    return "\n".join(
        f"({kind} name: (name) @n arguments: (arguments) (#any-of? @n {_quoted(names)})) @hit"
        for kind in ("member_call_expression", "nullsafe_member_call_expression")
    )


class _File:
    """One file's checks: its budget, tree root and the tree nodes they may still look at."""

    def __init__(self, root: Node, source: bytes, budget: Budget) -> None:
        self.root, self.source, self.budget = root, source, budget
        self.steps = FILE_STEPS
        self.credentials: bool | None = None  # an Allow-Credentials: true header in the file

    def step(self) -> bool:
        """Takes one node from the file's allowance; False (counted once per check) past it."""
        if self.steps == 0:
            self.budget.skip(SkipReason.RULE_CAP)
            return False
        self.steps -= 1
        return True


def _holds(
    f: _File, node: Node | None, test: Callable[[Node], bool], skip: frozenset[str] = frozenset()
) -> bool | None:
    """Whether a node in the subtree passes `test`, in one cursor walk (not entering nodes of
    the `skip` types); None past the file's allowance (counted)."""
    if node is None:
        return False
    cursor = node.walk()
    while True:
        if not f.step():
            return None
        current = cursor.node
        if current is not None and test(current):
            return True
        if (current is None or current.type not in skip) and cursor.goto_first_child():
            continue
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                return False


def _value_in(f: _File, node: Node | None) -> bool:
    """Not written out: a variable or a call inside (unknown past the allowance: no)."""
    return _holds(f, node, lambda n: n.type in _VALUES, _LITERALS) is True


def _variable_in(f: _File, node: Node | None) -> bool:
    return _holds(f, node, lambda n: n.type in _VARIABLES, _LITERALS) is True


def _arguments(hit: Node, limit: int) -> list[Node]:
    """The values of the call's first `limit` arguments, in one cursor walk."""
    args = hit.child_by_field_name("arguments")
    cursor = args.walk() if args is not None else None
    more = cursor is not None and cursor.goto_first_child()
    out: list[Node] = []
    while more and cursor is not None and len(out) < limit:
        node = cursor.node
        if node is not None and node.type == "argument" and node.named_child_count:
            value = node.named_child(node.named_child_count - 1)  # after a `name:` label
            if value is not None:
                out.append(value)
        more = cursor.goto_next_sibling()
    return out


def _name(hit: Node, source: bytes) -> bytes:
    """The called function's or method's own name."""
    node = hit.child_by_field_name("function") or hit.child_by_field_name("name")
    if node is not None and node.type == "qualified_name":
        node = node.named_child(node.named_child_count - 1)
    return b"" if node is None else text(node, source)


def _plain(node: Node | None, source: bytes) -> bytes | None:
    """A string literal's contents as written ("..." only without variables inside)."""
    if node is None or node.type not in ("string", "encapsed_string"):
        return None
    if node.type == "encapsed_string" and (
        node.named_child_count > 1
        or (
            node.named_child_count == 1
            and getattr(node.named_child(0), "type", "") != "string_content"
        )
    ):
        return None
    return text(node, source)[1:-1]


def _false(node: Node | None, source: bytes) -> bool:
    return node is not None and (
        (node.type == "boolean" and text(node, source).lower() == b"false")
        or (node.type == "integer" and text(node, source) == b"0")
    )


def _unwrap(node: Node | None) -> Node | None:
    while node is not None and node.type == "parenthesized_expression":
        node = node.named_child(0)
    return node


def _eval(f: _File, hit: Node, source: bytes) -> bool:
    return _value_in(f, next(iter(_arguments(hit, 1)), None))


def _shell(f: _File, hit: Node, source: bytes) -> bool:
    """Backticks with a value inside, or a shell function whose command is not written out (a
    proc_open command array runs no shell)."""
    if hit.type == "shell_command_expression":
        return _value_in(f, hit)
    if hit.type != "function_call_expression":
        return False  # a method named exec (sql_concat's)
    command = next(iter(_arguments(hit, 1)), None)
    if command is not None and command.type == "array_creation_expression":
        return False
    return _value_in(f, command)


def _unserialize(f: _File, hit: Node, source: bytes) -> bool:
    """Data not written out, unless the options say `'allowed_classes' => false`."""
    args = _arguments(hit, 2)
    if not args or not _value_in(f, args[0]):
        return False
    if len(args) == 2 and args[1].type == "array_creation_expression":
        for element in named_items(args[1], f.budget):
            key, value = element.named_child(0), element.named_child(element.named_child_count - 1)
            if _plain(key, source) == b"allowed_classes" and _false(value, source):
                return False
    return True


def _include(f: _File, hit: Node, source: bytes) -> bool:
    return _variable_in(f, hit)


_QUERY_AT = {b"mysqli_query": 1, b"mysqli_multi_query": 1, b"mysqli_real_query": 1}


def _sql(f: _File, hit: Node, source: bytes) -> bool:
    """The query (second argument of mysqli_*, last of pg_query's first two, else first) is
    joined with `.` or a "..." string or heredoc with a value inside."""
    name = _name(hit, source)
    function = hit.type == "function_call_expression"
    if name.decode() not in (_SQL_FUNCTIONS if function else _SQL_METHODS).split():
        return False  # the exec function (shell_exec's)
    args = _arguments(hit, 2)
    at = _QUERY_AT.get(name, len(args) - 1 if name.startswith(b"pg_") else 0)
    query = _unwrap(args[at]) if 0 <= at < len(args) else None
    if query is None:
        return False
    joined = query.type == "binary_expression" and (
        getattr(query.child_by_field_name("operator"), "type", None) == "."
    )
    return (joined or query.type in ("encapsed_string", "heredoc")) and _value_in(f, query)


def _password_name(node: Node, source: bytes) -> bool:
    return node.type in ("name", "string_content") and text(node, source)[:4].lower() == b"pass"


def _weak_hash(f: _File, hit: Node, source: bytes) -> bool:
    """md5 or sha1 of (or hash('md5' or 'sha1', ...) on) a value with a name starting with
    pass."""
    args = _arguments(hit, 2)
    if _name(hit, source) == b"hash":
        if len(args) < 2 or (_plain(args[0], source) or b"").lower() not in (b"md5", b"sha1"):
            return False
        args = args[1:]
    return bool(args) and _holds(f, args[0], lambda n: _password_name(n, source)) is True


_SECRET_SCOPES = {"function_definition", "method_declaration"}
_WORD = re.compile(rb"\w+")


def _secret_context(f: _File, hit: Node, source: bytes) -> bool:
    """The call is inside a function or method, or the right side of an assignment, named like
    a token, secret, password, nonce, salt or API key (the last name part of the target:
    `$this->token`, `$_SESSION['csrf_token']`). Found going down from the root."""
    node: Node | None = f.root
    while node is not None and node != hit:
        if not f.step():
            return False
        if node.type in _SECRET_SCOPES:
            name = node.child_by_field_name("name")
            if name is not None and secret_name(text(name, source)):
                return True
        elif node.type == "assignment_expression":
            left = node.child_by_field_name("left")
            words = _WORD.findall(text(left, source)[:200]) if left is not None else []
            if words and secret_name(words[-1]):
                return True
        node = node.child_with_descendant(hit)
    return False


_ACAO = re.compile(rb"\s*access-control-allow-origin\s*:\s*\*\s*", re.IGNORECASE)
# One class between the separator and `true`, so a long run of spaces is read once (two `\s*`
# around an optional quote backtracked quadratically).
_CREDENTIALS = re.compile(
    rb"access-control-allow-credentials['\"]?\s*(?::|,|=>)[\s'\"]*true", re.IGNORECASE
)


def _cors_kind(f: _File, hit: Node, source: bytes) -> int:
    """0: not an any-origin header; 1: `Access-Control-Allow-Origin: *` (header() with one
    string, or a set/header/withHeader method with the name and "*"); 2: the same in a file
    that also sets Access-Control-Allow-Credentials to true."""
    if hit.type == "function_call_expression":
        args = _arguments(hit, 1)
        star = bool(args) and _ACAO.fullmatch(_plain(args[0], source) or b"") is not None
    else:
        args = _arguments(hit, 2)
        star = (
            len(args) == 2
            and (_plain(args[0], source) or b"").lower() == b"access-control-allow-origin"
            and _plain(args[1], source) == b"*"
        )
    if not star:
        return 0
    if f.credentials is None:
        f.credentials = _CREDENTIALS.search(source) is not None
    return 2 if f.credentials else 1


_COOKIE_KEYS = {b"secure", b"httponly"}
_INI_COOKIE = {b"session.cookie_secure", b"session.cookie_httponly"}
_POSITIONS = {b"setcookie": (5, 6), b"setrawcookie": (5, 6), b"session_set_cookie_params": (3, 4)}


def _cookie(f: _File, hit: Node, source: bytes) -> bool:
    """`'secure'` or `'httponly'` => false in an options array, false at the Secure or HttpOnly
    position, or ini_set of session.cookie_secure or _httponly to false, 0, "0", "off" or ""."""
    name = _name(hit, source)
    if name == b"ini_set":
        args = _arguments(hit, 2)
        return (
            len(args) == 2
            and (_plain(args[0], source) or b"").lower() in _INI_COOKIE
            and (_false(args[1], source) or _plain(args[1], source) in (b"0", b"off", b""))
        )
    args = _arguments(hit, 7)
    for value in args:
        if value.type != "array_creation_expression":
            continue
        for element in named_items(value, f.budget):
            key, flag = element.named_child(0), element.named_child(element.named_child_count - 1)
            if key != flag and (_plain(key, source) or b"").lower() in _COOKIE_KEYS:
                if flag is not None and flag.type == "boolean" and _false(flag, source):
                    return True
    return any(
        i < len(args) and args[i].type == "boolean" and _false(args[i], source)
        for i in _POSITIONS.get(name, ())
    )


_WEAK_METHOD = re.compile(rb"(?:des|desx|rc2|rc4|bf|blowfish|cast5|idea|seed)(?:-|$)")


def _weak_cipher(f: _File, hit: Node, source: bytes) -> bool:
    """An mcrypt cipher constant, or openssl_encrypt/_decrypt with a weak method or ECB."""
    if hit.type == "argument":
        return True
    args = _arguments(hit, 2)
    method = (_plain(args[1], source) or b"").lower() if len(args) == 2 else b""
    return _WEAK_METHOD.match(method) is not None or method.endswith(b"-ecb")


_ANY_ADDRESS = re.compile(rb"[a-z]+://(?:0\.0\.0\.0|\[::\]):")


def _bind(f: _File, hit: Node, source: bytes) -> bool:
    """stream_socket_server("tcp://0.0.0.0:p" or "[::]:p"), socket_bind($s, "0.0.0.0" or "::")."""
    if _name(hit, source) == b"socket_bind":
        args = _arguments(hit, 2)
        return len(args) == 2 and _plain(args[1], source) in (b"0.0.0.0", b"::")
    address = _plain(next(iter(_arguments(hit, 1)), None), source)
    return address is not None and _ANY_ADDRESS.match(address.lower()) is not None


_CURL_VERIFY = "CURLOPT_SSL_VERIFYPEER CURLOPT_SSL_VERIFYHOST"
_CURL_VERIFY += " CURLOPT_PROXY_SSL_VERIFYPEER CURLOPT_PROXY_SSL_VERIFYHOST"
_FALSE = '"^([Ff][Aa][Ll][Ss][Ee]|0)$"'
_KEY = "[(name) @k (string (string_content) @k) (encapsed_string (string_content) @k)]"
_TLS = "\n".join(
    (
        "(function_call_expression function: (name) @n arguments: (arguments . (argument) ."
        ' (argument (name) @k) . (argument [(boolean) (integer)] @v)) (#eq? @n "curl_setopt")'
        f" (#any-of? @k {_quoted(_CURL_VERIFY)}) (#match? @v {_FALSE})) @hit",
        f"(array_element_initializer {_KEY} [(boolean) (integer)] @v"
        f' (#any-of? @k {_quoted(_CURL_VERIFY)} "verify_peer" "verify_peer_name" "verify")'
        f" (#match? @v {_FALSE})) @hit",
    )
)
_OLD = "CURL_SSLVERSION_TLSv1 CURL_SSLVERSION_TLSv1_0 CURL_SSLVERSION_TLSv1_1"
_OLD += " CURL_SSLVERSION_SSLv2 CURL_SSLVERSION_SSLv3"
_OLD += "".join(
    f" STREAM_CRYPTO_METHOD_{v}_{side}"
    for v in ("SSLv2", "SSLv3", "TLSv1_0", "TLSv1_1")
    for side in ("CLIENT", "SERVER")
)
_SSLVERSION = '"CURLOPT_SSLVERSION" "CURLOPT_PROXY_SSLVERSION"'
_TLS_OLD = "\n".join(
    (
        f"(argument (name) @c (#any-of? @c {_quoted(_OLD)})) @hit",
        f"(array_element_initializer (_) (name) @c (#any-of? @c {_quoted(_OLD)})) @hit",
        "(function_call_expression function: (name) @n arguments: (arguments . (argument) ."
        ' (argument (name) @k) . (argument (integer) @v)) (#eq? @n "curl_setopt")'
        f' (#any-of? @k {_SSLVERSION}) (#match? @v "^[1-5]$")) @hit',
        f"(array_element_initializer (name) @k (integer) @v (#any-of? @k {_SSLVERSION})"
        ' (#match? @v "^[1-5]$")) @hit',
    )
)
_MCRYPT = "MCRYPT_DES MCRYPT_3DES MCRYPT_TRIPLEDES MCRYPT_RC2 MCRYPT_ARCFOUR MCRYPT_BLOWFISH"
_MCRYPT += " MCRYPT_MODE_ECB"
_CORS_HIGH = "php.cors_any_origin_credentials"
_CORS_LOW = "php.cors_any_origin"
_HEADER_METHODS = "set header withHeader withAddedHeader setHeader"
_SQL_FUNCTIONS = "mysqli_query mysqli_multi_query mysqli_real_query mysql_query pg_query"
_SQL_FUNCTIONS += " pg_send_query"
_SQL_METHODS = "query exec multi_query real_query"
# Rule id: the names (functions, methods, "`" for backticks, mcrypt constants) it takes from
# the one shared query below; each rule's check tells a function from a method of that name.
_NAMES = {
    "php.eval": "eval",
    "php.shell_exec": "exec system passthru shell_exec popen proc_open `",
    "php.unserialize": "unserialize",
    "php.sql_concat": f"{_SQL_FUNCTIONS} {_SQL_METHODS}",
    "php.weak_hash": "md5 sha1 hash",
    "php.insecure_random": "rand mt_rand uniqid",
    _CORS_HIGH: f"header {_HEADER_METHODS}",
    _CORS_LOW: f"header {_HEADER_METHODS}",
    "php.cookie_insecure": "setcookie setrawcookie session_set_cookie_params ini_set",
    "php.weak_cipher": f"openssl_encrypt openssl_decrypt {_MCRYPT}",
    "php.bind_all_interfaces": "stream_socket_server socket_bind",
}
_FUNCTIONS = " ".join(
    sorted({n for names in _NAMES.values() for n in names.split()} - set(_MCRYPT.split()) - {"`"})
)
_METHODS = f"{_HEADER_METHODS} {_SQL_METHODS}"
# One walk of the patterns for every call rule (one pattern per rule took twice as long).
_SHARED = "\n".join(
    (
        _call(_FUNCTIONS),
        _method(_METHODS),
        '(shell_command_expression . "`" @n) @hit',
        f"(argument (name) @n (#any-of? @n {_quoted(_MCRYPT)})) @hit",
    )
)


def _shared(rule_id: str, words: tuple[str, ...]) -> PatternRule:
    return PatternRule(
        rule_id, "php", _SHARED, words=words, names=frozenset(_NAMES[rule_id].split())
    )


RULES = (
    _shared("php.eval", ("eval",)),
    _shared("php.shell_exec", ("exec", "system", "passthru", "popen", "proc_open", "`")),
    _shared("php.unserialize", ("unserialize",)),
    PatternRule(
        "php.include_variable",
        "php",
        "[(include_expression) (include_once_expression) (require_expression)"
        " (require_once_expression)] @hit",
        words=("include", "require"),
    ),
    _shared("php.sql_concat", ("query", "exec")),
    _shared("php.weak_hash", ("md5", "sha1", "MD5", "SHA1", "Md5", "Sha1")),
    PatternRule("php.tls_verify_off", "php", _TLS, words=("verify", "VERIFY")),
    _shared("php.insecure_random", ("rand", "uniqid")),
    _shared(_CORS_HIGH, ("redentials", "REDENTIALS")),
    _shared(_CORS_LOW, ("ccess-", "CCESS-")),
    PatternRule("php.tls_old_version", "php", _TLS_OLD, words=("SSLVERSION", "CRYPTO_METHOD")),
    _shared("php.cookie_insecure", ("cookie",)),
    _shared("php.weak_cipher", ("openssl_", "MCRYPT_")),
    _shared("php.bind_all_interfaces", ("0.0.0.0", "[::]", "'::'", '"::"')),
)

_FIRES: dict[str, Callable[[_File, Node, bytes], bool]] = {
    "php.eval": _eval,
    "php.shell_exec": _shell,
    "php.unserialize": _unserialize,
    "php.include_variable": _include,
    "php.sql_concat": _sql,
    "php.weak_hash": _weak_hash,
    "php.insecure_random": _secret_context,
    "php.cookie_insecure": _cookie,
    "php.weak_cipher": _weak_cipher,
    "php.bind_all_interfaces": _bind,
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
    return run_rules("php", tree, source, rules, budget)
