"""Java pattern rules (rule text lives in rules.py). Only .java files use them.

Classes are matched by their simple name or their full name as written (`MessageDigest` or
`java.security.MessageDigest`); import lines are not read, so a class of your own with the
same name counts, and nothing depends on how many names a file imports. A `Runtime` variable is
found by a `Runtime <name>` declaration anywhere in the file text.
NOT detected: static imports (`getRuntime().exec(c)`, `getInstance("MD5")` without the class),
a Runtime held in a field reached as `this.rt`, `ProcessBuilder` (also with `sh -c`), a query,
command or algorithm name built on an earlier line or held in a constant, queries run through
other APIs (JdbcTemplate, JPA createQuery, Hibernate), `DigestUtils.md5Hex`, other XML
factories (TransformerFactory, SchemaFactory, XMLReaderFactory), a factory hardened in another
method than the one that creates it (or through a helper variable naming the feature),
ObjectInputStream subclasses created by name, a trust manager that catches and ignores the
error, a `verify` or `checkServerTrusted` body that does more than return, a HostnameVerifier
given as a method reference, after the first variable of its declaration, to OkHttp's
`.hostnameVerifier(...)` or to `new SSLConnectionSocketFactory(ctx, ...)`, weak algorithms
named to KeyGenerator or SecretKeySpec, algorithm names in text blocks, a query argument built
with `?:`, `.concat(...)` or a StringBuilder, `x.formatted(...)` where only `x` is not
literal (the text .formatted is called on is not checked), and String.format arguments that
are not names (`new Foo()`, `-1`, `null`, `String.class` count as written out). A factory
created in an instance initialiser block (`{ ... }` in a class) is scoped to the whole class
body, so a setting in any method of the class exempts it.
Known false positives: exec and the SQL methods fire on any name in the argument (a constant
too) and SQL on any object's execute*/addBatch/prepare*; every ObjectInputStream is reported,
also with an ObjectInputFilter set; every java.util.Random, Math.random and ThreadLocalRandom
is reported, whatever the numbers are for (the engine lowers it to INFO when any folder in the
path is named test, tests, fixtures, examples or docs); `String.format(Locale.US, ...)` fires
because Locale.US is a name. A DTD setting written in a comment with its value counts as
hardening (a possible miss).
Network, TLS, cookie and token rules read only values written out in the call or annotation.
NOT detected: `@CrossOrigin` with no origins (Spring's default), origins held in a constant or
read from settings. A CORS builder chain over several lines is reported on the chain's first
line; `setAllowCredentials(true)` and `addAllowedOrigin("*")` in separate statements give the
LOW rule, not the HIGH one (only one chain is read). Known false positives: any
`new InetSocketAddress("0.0.0.0", ...)`, also one that is never bound.
"""

import re
from bisect import bisect_left
from functools import lru_cache, partial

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
    text,
)
from tervon.engines.codebase.secrets import RawHit

_WALK = 2000  # tree levels or block items looked at; past it the match is counted as rule_cap
_FIRST = "arguments: (argument_list . (_) @nonliteral)"
_COMMENTS = {"line_comment", "block_comment"}
_RUNTIME_VAR = re.compile(rb"\bRuntime\s+([A-Za-z_$][\w$]*)")
_XXE_ID = "java.xxe_default_factory"  # its exempt check is bound to each file in scan()
_TRUST_ID = "java.trust_all_certs"
_SCOPES = {
    "method_declaration",
    "constructor_declaration",
    "compact_constructor_declaration",
    "static_initializer",
}
_BODIES = {"class_body", "enum_body", "interface_body", "record_body"}  # a field's scope
# One of these settings, with the value that turns DTDs or external entities off, in the same
# method (or class body, for a field or initialiser block); ACCESS_EXTERNAL_DTD also in its
# string spelling. FEATURE_SECURE_PROCESSING and
# setExpandEntityReferences(false) alone do not count; a name held in a helper constant is not
# followed.
_END = rb"(?![\w$])"  # `true`, not `trueValue`
_OFF = rb"\s*,\s*(?:false|Boolean\.FALSE)" + _END
# Every alternative starts with its own text, so `re` can skip ahead to a first character
# (a grouped first alternative made this regex about 12 times slower per byte).
_HARDENED = re.compile(
    rb'disallow-doctype-decl"\s*,\s*(?:true|Boolean\.TRUE)'
    + _END
    + b"|".join(
        (b"",)
        + tuple(
            key + _OFF
            for key in (
                b'external-general-entities"',
                b'external-parameter-entities"',
                b'load-external-dtd"',
                b"SUPPORT_DTD",
                b"IS_SUPPORTING_EXTERNAL_ENTITIES",
                b'supportDTD"',
                b'isSupportingExternalEntities"',
            )
        )
    )
    + rb'|ACCESS_EXTERNAL_DTD\s*,\s*""|accessExternalDTD"\s*,\s*""'
)


def _class(name: str, package: str) -> frozenset[str]:
    return frozenset({name, f"{package}.{name}"})


def _invoke(names: str, args: str = "") -> str:
    """`<object>.<name>(...)` for each of `names`; the object is captured as the callee."""
    quoted = " ".join(f'"{n}"' for n in names.split())
    return (
        "(method_invocation object: (_) @callee name: (identifier) @name"
        f" {args} (#any-of? @name {quoted})) @hit"
    )


def _created(name: str, package: str) -> str:
    return (
        f'(object_creation_expression type: (_) @t (#any-of? @t "{name}" "{package}.{name}")) @hit'
    )


def _string(regex: str) -> str:
    return (
        f'arguments: (argument_list . (string_literal (string_fragment) @v)) (#match? @v "{regex}")'
    )


_EXEC = "\n".join(
    (
        # Runtime.getRuntime().exec(...)
        "(method_invocation object: (method_invocation object: (_) @callee name: (identifier) @g)"
        f' name: (identifier) @name {_FIRST} (#eq? @g "getRuntime") (#eq? @name "exec")) @hit',
        # rt.exec(...): kept only where the file declares `Runtime rt` (no @callee)
        f"(method_invocation object: (identifier) name: (identifier) @name {_FIRST}"
        ' (#eq? @name "exec")) @hit',
    )
)
_SQL_METHODS = " ".join(
    f'"{n}"'
    for n in (
        "execute executeQuery executeUpdate executeLargeUpdate addBatch prepareStatement "
        "prepareCall"
    ).split()
)
# Joined with +, or String.format/.formatted whose arguments are not all literals (the text a
# .formatted is called on is not checked).
_SQL = (
    "(method_invocation name: (identifier) @m arguments: (argument_list . [(binary_expression"
    ' operator: "+") @nonliteral (method_invocation name: (identifier) @f arguments:'
    ' (argument_list) @nonliteral (#any-of? @f "format" "formatted"))])'
    f" (#any-of? @m {_SQL_METHODS})) @hit"
)
_FACTORIES = "newInstance newDefaultInstance newNSInstance newDefaultNSInstance newFactory"
_XXE = _invoke(_FACTORIES + " newDefaultFactory")
_WEAK_HASH = _invoke("getInstance", _string("(?i)^(md2|md4|md5|sha|sha-?1)$"))
# A weak algorithm, or ECB (named, or AES's default when no mode is given). RSA/ECB is how Java
# names plain RSA (it has no block mode), so it is not reported.
_WEAK_CIPHER = _invoke(
    "getInstance",
    _string(
        "(?i)^((des|desede|tripledes|3des|rc2|rc4|arcfour|blowfish)(/.*)?|aes"
        "|(?!rsa/)[^/]+/ecb(/.*)?)$"
    ),
)
_VERIFIER_LAMBDA = "(lambda_expression body: [(true) (block)]) @hit"
_TRUST = "\n".join(
    (
        '(method_declaration name: (identifier) @n @hit (#eq? @n "checkServerTrusted"))',
        "(method_declaration name: (identifier) @n @hit parameters: (formal_parameters ."
        " (formal_parameter) . (formal_parameter type: (type_identifier) @t) .)"
        ' (#eq? @n "verify") (#eq? @t "SSLSession"))',
        "(method_invocation name: (identifier) @m arguments: (argument_list ."
        f' {_VERIFIER_LAMBDA} .) (#any-of? @m "setHostnameVerifier" "setDefaultHostnameVerifier"))',
        # Only the first variable of a declaration: one match per declaration.
        *(
            f"({kind} type: (type_identifier) @t . (variable_declarator value:"
            f' {_VERIFIER_LAMBDA}) (#eq? @t "HostnameVerifier"))'
            for kind in ("local_variable_declaration", "field_declaration")
        ),
    )
)
_RANDOM = _created("Random", "java.util") + "\n" + _invoke("random current")


def _quoted(values: str) -> str:
    return " ".join(f'"{v}"' for v in values.split())


_BIND = (
    "(object_creation_expression type: (_) @t arguments: (argument_list . (string_literal"
    ' (string_fragment) @v)) (#any-of? @t "InetSocketAddress" "java.net.InetSocketAddress")'
    ' (#any-of? @v "0.0.0.0" "::")) @hit'
)
_ORIGIN_METHODS = _quoted(
    "allowedOrigins allowedOriginPatterns addAllowedOrigin addAllowedOriginPattern"
)
_CORS = "\n".join(
    (
        '(annotation name: (_) @n arguments: (annotation_argument_list) (#any-of? @n "CrossOrigin"'
        ' "org.springframework.web.bind.annotation.CrossOrigin")) @hit',
        "(method_invocation name: (identifier) @m arguments: (argument_list (string_literal"
        f' (string_fragment) @v)) (#any-of? @m {_ORIGIN_METHODS}) (#eq? @v "*")) @hit',
    )
)
_CORS_ALONE = (
    _CORS + "\n(method_invocation name: (identifier) @m arguments: (argument_list . (string_literal"
    " (string_fragment) @k) . (string_literal (string_fragment) @v) .)"
    ' (#any-of? @m "setHeader" "addHeader")'
    ' (#match? @k "^[Aa]ccess-[Cc]ontrol-[Aa]llow-[Oo]rigin$") (#eq? @v "*")) @hit'
)
_ORIGIN_KEYS = {b"origins", b"value", b"originPatterns"}
_STAR = (b'"*"',)


def _star_value(node: Node | None, source: bytes, budget: Budget) -> bool:
    """`"*"`, or an array of values with a `"*"` item (one level)."""
    if node is not None and node.type == "element_value_array_initializer":
        return any(text(n, source) in _STAR for n in named_items(node, budget))
    return node is not None and text(node, source) in _STAR


def _credentials_chain(root: Node, budget: Budget, hit: Node, source: bytes) -> bool | None:
    """Whether `.allowCredentials(true)` is called later in the same call chain as `hit` (an
    ancestor whose object holds it), found going down from the root; None past the walk."""
    node: Node | None = root
    for _ in range(_WALK):
        if node is None or node == hit:
            return False
        child = node.child_with_descendant(hit)
        if (
            node.type == "method_invocation"
            and child == node.child_by_field_name("object")
            and text(node.child_by_field_name("name") or node, source) == b"allowCredentials"
            and text(node.child_by_field_name("arguments") or node, source).replace(b" ", b"")
            == b"(true)"
        ):
            return True
        node = child
    budget.skip(SkipReason.RULE_CAP)  # nested past the walk: not reported, counted
    return None


def _cors_kind(root: Node, budget: Budget, hit: Node, source: bytes) -> int:
    """0: no origin of "*" (or past the walk); 1: "*" alone; 2: "*" with allowCredentials true
    in the same annotation or call chain. A header is "*" alone."""
    if hit.type == "annotation":
        star = credentials = False
        for arg in named_items(hit.child_by_field_name("arguments"), budget):
            if arg.type != "element_value_pair":
                star = star or _star_value(arg, source, budget)
                continue
            key = text(arg.child_by_field_name("key") or arg, source)
            value = arg.child_by_field_name("value")
            star = star or (key in _ORIGIN_KEYS and _star_value(value, source, budget))
            credentials = credentials or (
                key == b"allowCredentials"
                and value is not None
                and text(value, source) == b'"true"'
            )
        return 0 if not star else 2 if credentials else 1
    name = text(hit.child_by_field_name("name") or hit, source)
    if name in (b"setHeader", b"addHeader"):
        return 1
    found = _credentials_chain(root, budget, hit, source)
    return 0 if found is None else 2 if found else 1


_OLD_TLS = '(#match? @v "^(TLSv1|TLSv1\\.1|SSLv3|SSLv2|SSLv2Hello)$")'
_TLS_OLD = "\n".join(
    (
        _invoke(
            "getInstance",
            "arguments: (argument_list . (string_literal (string_fragment) @v))" + " " + _OLD_TLS,
        ),
        "(method_invocation name: (identifier) @m arguments: (argument_list"
        " (array_creation_expression value: (array_initializer (string_literal (string_fragment)"
        f' @v)))) (#eq? @m "setEnabledProtocols") {_OLD_TLS}) @hit',
    )
)
_COOKIE = (
    "(method_invocation name: (identifier) @m arguments: (argument_list . (false) .)"
    ' (#any-of? @m "setSecure" "setHttpOnly" "secure" "httpOnly")) @hit'
)
_JWT = "\n".join(
    (
        "(method_invocation name: (identifier) @m (#any-of? @m"
        ' "parseUnsecuredClaims" "parseUnsecuredContent" "parseClaimsJwt" "parsePlaintextJwt"'
        ' "unsecured")) @hit',
        "(method_invocation object: (identifier) @o name: (identifier) @m"
        ' (#eq? @o "Algorithm") (#eq? @m "none")) @hit',
    )
)
_CORS_HIGH = "java.cors_any_origin_credentials"
_CORS_LOW = "java.cors_any_origin"


def _items(block: Node | None, budget: Budget) -> list[Node] | None:
    """The block's statements without comments, or None past _WALK items (counted)."""
    out: list[Node] = []
    cursor = block.walk() if block is not None else None
    more = cursor.goto_first_child() if cursor is not None else False
    for _ in range(_WALK):
        if not more or cursor is None:
            return out
        node = cursor.node
        if node is not None and node.is_named and node.type not in _COMMENTS:
            out.append(node)
            if len(out) > 1:
                return out  # every caller only needs to know about 0 or 1 statements
        more = cursor.goto_next_sibling()
    budget.skip(SkipReason.RULE_CAP)
    return None


def _returns_true(body: Node | None, budget: Budget) -> bool:
    if body is not None and body.type == "true":
        return True
    items = _items(body, budget)
    if items is None or len(items) != 1 or items[0].type != "return_statement":
        return False
    value = items[0].named_children
    return len(value) == 1 and value[0].type == "true"


def _trusts_anything(budget: Budget, hit: Node, source: bytes, _resolve: Resolve) -> bool:
    """Exempt unless the trust check does nothing: an empty (or bare `return;`)
    checkServerTrusted, or a verify(.., SSLSession) / HostnameVerifier lambda that only
    returns true."""
    if hit.type == "lambda_expression":
        return not _returns_true(hit.child_by_field_name("body"), budget)
    method = hit.parent
    body = method.child_by_field_name("body") if method is not None else None
    if source[hit.start_byte : hit.end_byte] == b"verify":
        return not _returns_true(body, budget)
    items = _items(body, budget) if body is not None else None
    if items is None:
        return True
    return not all(i.type == "return_statement" and i.named_child_count == 0 for i in items)


@lru_cache(maxsize=1)  # one search per file, not per match (bytes cache their hash)
def _runtime_names(source: bytes) -> frozenset[bytes]:
    return frozenset(m.group(1) for m in _RUNTIME_VAR.finditer(source))


def _not_a_runtime(hit: Node, source: bytes, _resolve: Resolve) -> bool:
    """`x.exec(...)` is kept only where the file declares `Runtime x`."""
    obj = hit.child_by_field_name("object")
    if obj is None or obj.type != "identifier":
        return False  # Runtime.getRuntime().exec: its callee was checked
    return source[obj.start_byte : obj.end_byte] not in _runtime_names(source)


def _hardened_scope(
    root: Node,
    budget: Budget,
    found: list[list[int]],
    hit: Node,
    source: bytes,
    _resolve: Resolve,
) -> bool:
    """Exempt when the method (or static block, or class body for a field or initialiser block)
    that creates the factory also turns DTDs or external entities off. The file is searched once
    for those settings (`found` holds their offsets); a scope is hardened if one lies inside it.
    The scope is found going down from the root (Node.parent costs a walk from the root each
    time, so going up is quadratic)."""
    if not found:
        found.append([m.start() for m in _HARDENED.finditer(source)])
    scope = root
    node: Node | None = root
    for _ in range(_WALK):
        if node is None or node == hit:
            offsets = found[0]
            i = bisect_left(offsets, scope.start_byte)
            return i < len(offsets) and offsets[i] < scope.end_byte
        if node.type in _SCOPES or (node.type in _BODIES and scope.type not in _SCOPES):
            scope = node
        node = node.child_with_descendant(hit)
    budget.skip(SkipReason.RULE_CAP)  # nested past the walk: not reported, counted
    return True


RULES = (
    PatternRule(
        "java.runtime_exec",
        "java",
        _EXEC,
        _class("Runtime", "java.lang"),
        _not_a_runtime,
        ("exec",),
        callee_optional=True,  # the `rt.exec` pattern is checked by the file's declarations
    ),
    PatternRule("java.sql_concat", "java", _SQL, words=("execute", "addBatch", "prepare")),
    PatternRule(
        "java.object_input_stream",
        "java",
        _created("ObjectInputStream", "java.io"),
        words=("ObjectInputStream",),
    ),
    PatternRule(
        _XXE_ID,
        "java",
        _XXE,
        _class("DocumentBuilderFactory", "javax.xml.parsers")
        | _class("SAXParserFactory", "javax.xml.parsers")
        | _class("XMLInputFactory", "javax.xml.stream"),
        words=("DocumentBuilderFactory", "SAXParserFactory", "XMLInputFactory"),
    ),
    PatternRule(
        "java.weak_hash",
        "java",
        _WEAK_HASH,
        _class("MessageDigest", "java.security"),
        words=("MessageDigest",),
    ),
    PatternRule(
        "java.weak_cipher",
        "java",
        _WEAK_CIPHER,
        _class("Cipher", "javax.crypto"),
        words=("Cipher",),
    ),
    PatternRule(
        _TRUST_ID,
        "java",
        _TRUST,
        words=("checkServerTrusted", "SSLSession", "HostnameVerifier"),
    ),
    PatternRule(
        "java.insecure_random",
        "java",
        _RANDOM,
        _class("Math", "java.lang") | _class("ThreadLocalRandom", "java.util.concurrent"),
        words=("Random", "random"),
        callee_optional=True,  # `new Random()` has no callee
    ),
    PatternRule("java.bind_all_interfaces", "java", _BIND, words=("0.0.0.0", '"::"')),
    PatternRule(_CORS_HIGH, "java", _CORS, words=("allowCredentials",)),
    PatternRule(
        _CORS_LOW,
        "java",
        _CORS_ALONE,
        words=("CrossOrigin", "llowedOrigin", "ccess-"),
    ),
    PatternRule(
        "java.tls_old_version",
        "java",
        _TLS_OLD,
        _class("SSLContext", "javax.net.ssl"),
        words=("SSLContext", "setEnabledProtocols"),
        callee_optional=True,  # the setEnabledProtocols pattern has no callee
    ),
    PatternRule(
        "java.cookie_insecure",
        "java",
        _COOKIE,
        words=("setSecure", "setHttpOnly", "secure(", "httpOnly("),
    ),
    PatternRule(
        "java.jwt_no_verify",
        "java",
        _JWT,
        words=("Unsecured", "unsecured", "parseClaimsJwt", "parsePlaintextJwt", "Algorithm"),
    ),
)


def scan(tree: tree_sitter.Tree, source: bytes, budget: Budget) -> list[RawHit]:
    cors = partial(_cors_kind, tree.root_node, budget)
    cache: dict[tuple[int, int], int] = {}  # this file's
    per_file: dict[str, Exempt] = {  # exempt checks bound to this file's tree and budget
        _XXE_ID: partial(_hardened_scope, tree.root_node, budget, []),
        _TRUST_ID: partial(_trusts_anything, budget),
        _CORS_HIGH: kind_exempt(cache, cors, 2),
        _CORS_LOW: kind_exempt(cache, cors, 1),
    }
    rules = [r._replace(exempt=per_file[r.rule_id]) if r.rule_id in per_file else r for r in RULES]
    return run_rules("java", tree, source, rules, budget)
