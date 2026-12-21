"""Pattern rules: tree-sitter queries run over a parsed file (the code is never run).

A rule's query captures the reported node as `@hit`; its #eq? and #any-of? predicates match
names (tests pin that they filter in the pinned tree-sitter). Optional captures checked here:
- `@nonliteral`: the match is dropped when this node (a keyword argument's value) is a plain
  literal (no identifier inside);
- `@callee`: with `calls` set, the callee's dotted name, after the file's Resolver (import
  aliases), must be one of `calls`.
`exempt(hit, source, resolve)` may drop a match. With `words` set, the rule is only run on a
file whose bytes contain one of them (every match needs one: a name the query looks for).

All the rules a file needs, and the resolver's patterns, run as one query (one walk of the
tree). Bounds: the query runs with a progress callback that halts it once the budget's deadline
passes, and its matches are checked only until then (the file is counted as `deadline`); per
rule per file at most MAX_HITS hits are kept (one per line) and MAX_EXAMINED matches examined,
the matches never examined are counted as `rule_cap`. Every walk here is iterative and
bounded. A hit's snippet is its source line cut to SNIPPET characters, control, format (bidi)
and separator characters replaced by spaces; a line that looks like it holds a secret is not
shown.
"""

import re
import unicodedata
from collections.abc import Callable, Sequence
from functools import cache, lru_cache
from typing import NamedTuple

import tree_sitter

from tervon.engines.codebase.budget import Budget, SkipReason
from tervon.engines.codebase.files import _HIDDEN
from tervon.engines.codebase.parsers import get_parser
from tervon.engines.codebase.secrets import RawHit, scan_secrets

MAX_HITS = 20  # kept hits per rule per file
MAX_EXAMINED = 1000  # matches examined per rule per file, kept or dropped
SNIPPET = 200
_WALK = 2000  # nodes looked at to tell a literal; past it the node counts as non-literal
_LONG = 100  # a hit this many bytes into its line is shown from the hit
_SECRET_LINE = "(line not shown: it may hold a secret)"
_DOTTED = re.compile(r"[^\W\d]\w*(?:\.[^\W\d]\w*)*")

Node = tree_sitter.Node
Resolve = Callable[[str], str]


class PatternRule(NamedTuple):
    rule_id: str
    language: str
    query: str
    calls: frozenset[str] = frozenset()
    exempt: Callable[[Node, bytes, Resolve], bool] | None = None
    words: tuple[str, ...] = ()


@cache
def compiled(language: str, query: str) -> tree_sitter.Query:
    grammar = get_parser(language).language
    assert grammar is not None  # get_parser always builds its parser with a language
    return tree_sitter.Query(grammar, query)


def _bounded_matches(
    language: str, query: str, node: Node, budget: Budget
) -> list[tuple[int, dict[str, list[Node]]]] | None:
    """The query's matches, or None when the budget's deadline halted it."""
    if budget.expired():
        return None
    halted = False

    def progress(_state: object) -> bool:
        nonlocal halted
        halted = halted or budget.expired()
        return halted

    matches = tree_sitter.QueryCursor(compiled(language, query)).matches(
        node, progress_callback=progress
    )
    return None if halted else matches


def dotted(source: bytes, node: Node | None) -> str:
    """The node's text as a dotted name (`os.path.join`), or "" if it is not one."""
    if node is None or node.end_byte - node.start_byte > 200:
        return ""
    text = re.sub(r"\s+", "", source[node.start_byte : node.end_byte].decode("utf-8", "replace"))
    return text if _DOTTED.fullmatch(text) else ""


def full_name(source: bytes, node: Node | None, resolve: Resolve) -> str:
    text = dotted(source, node)
    return resolve(text) if text else ""


def _literal(node: Node | None) -> bool:
    while node is not None and node.type == "comment":
        node = node.next_named_sibling
    if node is not None and node.type == "keyword_argument":
        node = node.child_by_field_name("value")  # `cmd=x`: only the value counts
    stack = [node] if node is not None else []
    for _ in range(_WALK):
        if not stack:
            return True
        current = stack.pop()
        if current.type == "identifier":
            return False
        stack.extend(current.children)
    return False


def _snippet(source: bytes, start: int) -> str:
    line_start = source.rfind(b"\n", 0, start) + 1
    if start - line_start > _LONG:
        line_start = start
    end = source.find(b"\n", line_start, line_start + 4 * SNIPPET)
    raw = source[line_start : end if end >= 0 else line_start + 4 * SNIPPET]
    text = "".join(
        " " if unicodedata.category(c) in _HIDDEN else c for c in raw.decode("utf-8", "replace")
    )
    text = text.strip()[:SNIPPET].rstrip()
    return _SECRET_LINE if scan_secrets("", text) else text


@lru_cache(maxsize=256)
def _combined(language: str, queries: tuple[str, ...]) -> tuple[str, tuple[int, ...]]:
    """The queries as one (one walk of the tree), and each pattern's query index."""
    owner: list[int] = []
    for i, query in enumerate(queries):
        owner += [i] * compiled(language, query).pattern_count
    return "\n".join(queries), tuple(owner)


class Resolver(NamedTuple):
    """Patterns (no `@hit`) run in the same walk as the rules; `build(matches, source)` turns
    their captures into the file's name resolver (for example its import aliases)."""

    query: str
    build: Callable[[list[dict[str, list[Node]]], bytes], Resolve]


def run_rules(
    language: str,
    tree: tree_sitter.Tree,
    source: bytes,
    rules: Sequence[PatternRule],
    budget: Budget,
    resolver: Resolver | None = None,
) -> list[RawHit]:
    """Hits in line order (one per rule per line). Without a resolver, names are taken as
    written."""
    rules = [
        rule
        for rule in rules
        if rule.language == language
        and (not rule.words or any(w.encode() in source for w in rule.words))
    ]
    if not rules:
        return []
    first = (resolver.query,) if resolver else ()
    query, owner = _combined(language, first + tuple(rule.query for rule in rules))
    matches = _bounded_matches(language, query, tree.root_node, budget)
    if matches is None:
        budget.skip(SkipReason.DEADLINE)
        return []
    shift = len(first)  # owner index of the first rule
    resolve: Resolve = str
    if resolver:
        resolve = resolver.build([caps for p, caps in matches if owner[p] < shift], source)
    lines: list[set[int]] = [set() for _ in rules]
    examined = [0] * len(rules)
    found: list[RawHit] = []
    for pattern, caps in matches:
        r = owner[pattern] - shift
        if r < 0:
            continue
        if budget.expired():  # the checks below are bounded per match, not per file
            budget.skip(SkipReason.DEADLINE)
            break
        rule = rules[r]
        if len(lines[r]) == MAX_HITS or examined[r] == MAX_EXAMINED:
            budget.skip(SkipReason.RULE_CAP)  # never examined
            continue
        examined[r] += 1
        hit = caps["hit"][0]
        line = hit.start_point.row + 1
        if line in lines[r]:
            continue
        if "nonliteral" in caps and _literal(caps["nonliteral"][0]):
            continue
        if rule.calls and full_name(source, caps["callee"][0], resolve) not in rule.calls:
            continue
        if rule.exempt is not None and rule.exempt(hit, source, resolve):
            continue
        lines[r].add(line)
        found.append(RawHit(rule.rule_id, line, _snippet(source, hit.start_byte)))
    return sorted(found, key=lambda h: h.line)
