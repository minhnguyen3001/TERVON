"""Python pattern rules (rule text lives in rules.py).

A call is matched by the last part of its name in the query, then by its full name in Python,
with the file's imports resolved: `import x.y as z`, `from x import name` and
`from x import name as alias`. NOT detected: an imported function renamed with `as` (its new
name is not looked for), `from x import *`, relative imports (`from .m import n`), indirect
calls (`f = os.system; f(x)`, getattr), names rebound after import, a query or command built on
an earlier line, `shell=True` given before the command, `hashlib.new("md5")`, `verify = False`
set on a session, debug mode turned on outside a run(...) call (`app.debug = True`) (the
synthetic evaluation, scripts/eval_codebase.py, measures some of these shapes as misses).
"""

from collections.abc import Callable

import tree_sitter

from tervon.engines.codebase.budget import Budget
from tervon.engines.codebase.patterns import (
    Node,
    PatternRule,
    Resolve,
    Resolver,
    dotted,
    full_name,
    run_rules,
)
from tervon.engines.codebase.secrets import RawHit


def _call(names: str, args: str = "") -> str:
    """Calls whose last name part is one of `names`; the callee is captured for `calls`."""
    quoted = " ".join(f'"{n}"' for n in names.split())
    return (
        "(call function: [(identifier) @name (attribute attribute: (identifier) @name)] @callee"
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
    names: str,
    calls: set[str],
    args: str = "",
    exempt: Callable[[Node, bytes, Resolve], bool] | None = None,
) -> PatternRule:
    query = _call(names, args)
    return PatternRule(rule_id, "python", query, frozenset(calls), exempt, tuple(names.split()))


_PICKLE = {
    f"{m}.{f}" for m in ("pickle", "cPickle", "_pickle", "marshal") for f in ("load", "loads")
}
_YAML = {"yaml.load", "yaml.load_all", "yaml.unsafe_load", "yaml.unsafe_load_all"}
RULES = (
    _by_name(
        "py.eval_exec", "eval exec", {"eval", "exec", "builtins.eval", "builtins.exec"}, _FIRST
    ),
    _by_name("py.os_system", "system popen", {"os.system", "os.popen"}, _FIRST),
    PatternRule(
        "py.subprocess_shell",
        "python",
        "(call arguments: (argument_list . (_) @nonliteral (keyword_argument name: (identifier) @k"
        ' value: (true))) (#eq? @k "shell")) @hit',
        words=("shell",),
    ),
    _by_name("py.pickle_load", "load loads", _PICKLE, _FIRST),
    _by_name(
        "py.yaml_unsafe_load", "load load_all unsafe_load unsafe_load_all", _YAML, "", _safe_loader
    ),
    PatternRule("py.sql_concat", "python", _SQL, words=("execute",)),
    _by_name("py.weak_hash", "md5 sha1", {"hashlib.md5", "hashlib.sha1"}, "", _not_for_security),
    PatternRule("py.tls_verify_off", "python", _keyword_call("verify", "false"), words=("verify",)),
    PatternRule(
        "py.flask_debug", "python", _keyword_call("debug", "true", "run"), words=("debug",)
    ),
    _by_name("py.tempfile_mktemp", "mktemp", {"tempfile.mktemp"}),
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
    return run_rules("python", tree, source, RULES, budget, Resolver(_IMPORTS, _aliases))
