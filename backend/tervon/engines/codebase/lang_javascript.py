"""JavaScript and TypeScript pattern rules (rule text lives in rules.py). The same queries run on
both grammars, except the JSX pattern (the TypeScript grammar has no JSX; .tsx is not wired).

A call is matched by the last part of its name in the query, then by its full name in Python,
with the file's imports resolved: `const x = require('m')`, `const {a, b: c} = require('m')`,
`import x from 'm'`, `import * as x from 'm'` and `import {a, b as c} from 'm'` (a `node:`
prefix is dropped; at most MAX_NAMES names in braces per file). `cp?.exec` counts as `cp.exec`.
NOT detected: an imported function renamed (`{exec as run}`, `{exec: run}`; its new name is
not looked for), a member taken from require on its own (`const run =
require('child_process').exec`), TypeScript `import cp = require(...)`, indirect calls
(`promisify(cp.exec)`, `(0, eval)(x)`, `el[k] = html`), `globalThis.Function`, names rebound
after import, a query or command built on an earlier line or wrapped in parentheses, `spawn`
with `shell: true`, `insertAdjacentHTML`, a quoted `'dangerouslySetInnerHTML'` key, Math.random
in a helper whose result is named like a token by its caller.
Known false positives (measured on the synthetic corpus, scripts/eval_codebase.py): innerHTML
and dangerouslySetInnerHTML given cleaned HTML (`DOMPurify.sanitize(html)`), Math.random in a
function named like a token for another use (`tokenRefreshDelay` jitter), createHash('md5')
for a non-security use such as an ETag.
"""

import re
from functools import lru_cache, partial

import tree_sitter

from tervon.engines.codebase.budget import Budget, SkipReason
from tervon.engines.codebase.patterns import Node, PatternRule, Resolve, Resolver, run_rules
from tervon.engines.codebase.secrets import RawHit

_LANGUAGES = ("javascript", "typescript")
MAX_NAMES = 2000  # imported names resolved per file; the rest are counted as import_cap
_WALK = 2000  # ancestors looked at for an enclosing function's name
_IDENTIFIERS = {"identifier", "shorthand_property_identifier_pattern"}
_RANDOM_ID = "js.math_random_secret"  # its exempt check is bound to each file's tree in scan
_SECRET_NAME = re.compile(rb"token|secret|passw", re.IGNORECASE)
_VERIFY = re.compile(rb"\bverify\s*\(")
_FIRST = "arguments: (arguments . (_) @nonliteral)"
_NONE = '(#eq? @v "none")'  # as jsonwebtoken spells it (its names are case-sensitive)
_CALLEE = "function: [(identifier) @name (member_expression property: (property_identifier) @name)]"


def _call(names: str, args: str = "") -> str:
    """Calls whose last name part is one of `names`; the callee is captured for `calls`."""
    quoted = " ".join(f'"{n}"' for n in names.split())
    return f"(call_expression {_CALLEE} @callee {args} (#any-of? @name {quoted})) @hit"


def _assigned(names: str, value: str) -> str:
    """`x.<name> = value` and `x.<name> += value`, for each of `names`."""
    quoted = " ".join(f'"{n}"' for n in names.split())
    return "\n".join(
        f"({kind} left: (member_expression property: (property_identifier) @p) right: {value}"
        f" (#any-of? @p {quoted})) @hit"
        for kind in ("assignment_expression", "augmented_assignment_expression")
    )


_EVAL = "\n".join(
    (
        _call("eval", _FIRST),
        # Only the last argument (the body): one match per call, however many arguments.
        "(call_expression function: (identifier) @name @callee arguments: (arguments (_)"
        ' @nonliteral .) (#eq? @name "Function")) @hit',
        "(new_expression constructor: (identifier) @name @callee arguments: (arguments (_)"
        ' @nonliteral .) (#eq? @name "Function")) @hit',
        _call(
            "setTimeout setInterval",
            'arguments: (arguments . [(template_string) (binary_expression operator: "+")]'
            " @nonliteral)",
        ),
    )
)
_GLOBALS = ("", "window.", "globalThis.", "self.")
_EVAL_CALLS = {f"{g}{n}" for g in _GLOBALS for n in ("eval", "setTimeout", "setInterval")}
_CP = (
    _call("exec execSync", _FIRST) + "\n"
    "(call_expression function: (member_expression object: (call_expression function:"
    " (identifier) @r arguments: (arguments . (string (string_fragment) @mod))) property:"
    " (property_identifier) @name) " + _FIRST + ' (#eq? @r "require")'
    ' (#any-of? @mod "child_process" "node:child_process") (#any-of? @name "exec" "execSync"))'
    " @hit"
)
_DOCUMENT = {f"{g}document.{n}" for g in _GLOBALS for n in ("write", "writeln")}
_SET_HTML = (
    "(pair key: (property_identifier) @a value: (_) @nonliteral"
    ' (#eq? @a "dangerouslySetInnerHTML")) @hit'
)
_JSX_HTML = (
    "(jsx_attribute (property_identifier) @a (jsx_expression (_) @nonliteral)"
    ' (#eq? @a "dangerouslySetInnerHTML")) @hit'
)
_SQL = (
    "(call_expression function: [(identifier) @m (member_expression property: (property_identifier)"
    ' @m)] arguments: (arguments . [(binary_expression operator: "+") (template_string'
    ' (template_substitution))] @nonliteral) (#eq? @m "query")) @hit'
)
_ZERO = '[(string (string_fragment) @v) (number) @v] (#eq? @k "NODE_TLS_REJECT_UNAUTHORIZED")'
_TLS = "\n".join(
    (
        '(pair key: (property_identifier) @k value: (false) (#eq? @k "rejectUnauthorized")) @hit',
        '(pair key: (string (string_fragment) @k) value: (false) (#eq? @k "rejectUnauthorized"))'
        " @hit",
        "(assignment_expression left: (member_expression property: (property_identifier) @k)"
        ' right: (false) (#eq? @k "rejectUnauthorized")) @hit',
        "(assignment_expression left: (member_expression property: (property_identifier) @k)"
        f' right: {_ZERO} (#eq? @v "0")) @hit',
        "(assignment_expression left: (subscript_expression index: (string (string_fragment) @k))"
        f' right: {_ZERO} (#eq? @v "0")) @hit',
    )
)
_RANDOM = (
    "(call_expression function: (member_expression object: (identifier) @o property:"
    ' (property_identifier) @p) (#eq? @o "Math") (#eq? @p "random")) @hit'
)
_WEAK_HASH = (
    f"(call_expression {_CALLEE} arguments: (arguments . (string (string_fragment) @v))"
    ' (#eq? @name "createHash") (#match? @v "^([mM][dD]5|[sS][hH][aA]1)$")) @hit'
)
_JWT = "\n".join(
    (
        _call("decode"),
        "(pair key: (property_identifier) @k value: (array (string (string_fragment) @v))"
        f' (#eq? @k "algorithms") {_NONE}) @hit',
        "(pair key: (property_identifier) @k value: (string (string_fragment) @v)"
        f' (#eq? @k "algorithm") {_NONE}) @hit',
    )
)
_FUNCTIONS = {
    "function_declaration",
    "generator_function_declaration",
    "function_expression",
    "function",
    "generator_function",
    "arrow_function",
    "method_definition",
}
_NAME_FIELD = {"variable_declarator": "name", "pair": "key", "assignment_expression": "left"}
_NAME_FIELD |= {"field_definition": "property", "public_field_definition": "name"}


def _outside_secret_function(
    root: Node, budget: Budget, hit: Node, source: bytes, _resolve: Resolve
) -> bool:
    """Drops Math.random unless an enclosing function is named like a token, secret or
    password (its own name, or the variable, key, property or field it is given to). The
    enclosing nodes are found going down from the root (Node.parent costs a walk from the root
    each time, so going up a deep tree is quadratic)."""
    parent: Node | None = None
    node: Node | None = root
    for _ in range(_WALK):
        if node is None or node == hit:
            return True
        if node.type in _FUNCTIONS:
            name = node.child_by_field_name("name")
            if name is None and parent is not None and parent.type in _NAME_FIELD:
                name = parent.child_by_field_name(_NAME_FIELD[parent.type])
            if name is not None and name.end_byte - name.start_byte <= 200:
                if _SECRET_NAME.search(source[name.start_byte : name.end_byte]):
                    return False
        parent, node = node, node.child_with_descendant(hit)
    budget.skip(SkipReason.RULE_CAP)  # nested past the walk: not reported, counted
    return True


@lru_cache(maxsize=1)  # one search per file, not per match (bytes cache their hash)
def _calls_verify(source: bytes) -> bool:
    return _VERIFY.search(source) is not None


def _verified_in_file(hit: Node, source: bytes, _resolve: Resolve) -> bool:
    """jwt.decode is reported only in a file that calls no verify(...); `none` always."""
    return hit.type == "call_expression" and _calls_verify(source)


def _rules(language: str) -> tuple[PatternRule, ...]:
    jsx = "\n" + _JSX_HTML if language == "javascript" else ""
    return (
        PatternRule(
            "js.eval",
            language,
            _EVAL,
            frozenset(_EVAL_CALLS | {"Function"}),
            words=("eval", "Function", "setTimeout", "setInterval"),
        ),
        PatternRule(
            "js.child_process_exec",
            language,
            _CP,
            frozenset({"child_process.exec", "child_process.execSync"}),
            words=("exec",),
            callee_optional=True,  # the inline require(...) pattern names the module itself
        ),
        PatternRule(
            "js.inner_html",
            language,
            _assigned("innerHTML outerHTML", "(_) @nonliteral")
            + "\n"
            + _call("write writeln", _FIRST),
            frozenset(_DOCUMENT),
            words=("innerHTML", "outerHTML", "write"),
            callee_optional=True,  # the assignment patterns have no callee
        ),
        PatternRule(
            "js.dangerously_set_inner_html",
            language,
            _SET_HTML + jsx,
            words=("dangerouslySetInnerHTML",),
        ),
        PatternRule("js.sql_concat", language, _SQL, words=("query",)),
        PatternRule(
            "js.tls_reject_unauthorized_off",
            language,
            _TLS,
            words=("rejectUnauthorized", "NODE_TLS_REJECT_UNAUTHORIZED"),
        ),
        PatternRule(
            _RANDOM_ID,
            language,
            _RANDOM,
            words=("random",),
        ),
        PatternRule("js.weak_hash", language, _WEAK_HASH, words=("createHash",)),
        PatternRule(
            "js.jwt_none_or_no_verify",
            language,
            _JWT,
            frozenset({"jsonwebtoken.decode", "jwt.decode"}),
            _verified_in_file,
            callee_optional=True,  # the `none` option patterns have no callee
            words=("decode", "none"),
        ),
    )


RULES = tuple(rule for language in _LANGUAGES for rule in _rules(language))

_REQUIRE = (
    " value: (call_expression function: (identifier) @req arguments: (arguments . (string"
    ' (string_fragment) @module))) (#eq? @req "require"))'
)
_FROM = " source: (string (string_fragment) @module))"
# A list of names is captured whole and walked here: a pattern per name kept one query state
# open per name until `require(...)` or `from` was reached (quadratic: 20,000 names took 17 s).
_IMPORTS = "\n".join(
    (
        "(variable_declarator name: (identifier) @alias" + _REQUIRE,
        "(variable_declarator name: (object_pattern) @names" + _REQUIRE,
        "(import_statement (import_clause (identifier) @alias)" + _FROM,
        "(import_statement (import_clause (namespace_import (identifier) @alias))" + _FROM,
        "(import_statement (import_clause (named_imports) @names)" + _FROM,
    )
)


def _text(source: bytes, node: Node) -> str:
    return source[node.start_byte : node.end_byte][:200].decode("utf-8", "replace")


def _local_and_name(item: Node) -> tuple[Node | None, Node | None]:
    """(local name, imported name) of one item in `{a, b: c}` or `{a, b as c}`."""
    if item.type == "shorthand_property_identifier_pattern":
        return item, item
    if item.type == "pair_pattern":
        return item.child_by_field_name("value"), item.child_by_field_name("key")
    if item.type == "import_specifier":
        name = item.child_by_field_name("name")
        return item.child_by_field_name("alias") or name, name
    return None, None  # rest, default values and other forms are not resolved


def _aliases(budget: Budget, matches: list[dict[str, list[Node]]], source: bytes) -> Resolve:
    """Maps a local name to `module` or `module.name` (any module text, so `jwt` from
    'jwt-simple' is never taken for jsonwebtoken). At most MAX_NAMES names in braces are read
    per file; the rest are counted as import_cap."""
    aliases: dict[str, str] = {}
    left = MAX_NAMES
    for caps in matches:
        module = _text(source, caps["module"][0]).removeprefix("node:")
        if "alias" in caps:
            aliases[_text(source, caps["alias"][0])] = module
            continue
        names = caps["names"][0]
        total = names.named_child_count
        cursor = names.walk()  # read only the first `left` items, not the whole list
        more = cursor.goto_first_child()
        seen = 0
        while more and seen < left:
            item = cursor.node
            if item is not None and item.is_named:
                seen += 1
                local, name = _local_and_name(item)
                if local is not None and name is not None and local.type in _IDENTIFIERS:
                    aliases[_text(source, local)] = f"{module}.{_text(source, name)}"
            more = cursor.goto_next_sibling()
        if total > seen:
            budget.skip(SkipReason.IMPORT_CAP, total - seen)
        left -= seen

    def resolve(full: str) -> str:
        head, dot, rest = full.partition(".")
        return aliases.get(head, head) + dot + rest

    return resolve


def scan(language: str, tree: tree_sitter.Tree, source: bytes, budget: Budget) -> list[RawHit]:
    exempt = partial(_outside_secret_function, tree.root_node, budget)  # this file's root
    rules = [r._replace(exempt=exempt) if r.rule_id == _RANDOM_ID else r for r in RULES]
    resolver = Resolver(_IMPORTS, partial(_aliases, budget))
    return run_rules(language, tree, source, rules, budget, resolver)
