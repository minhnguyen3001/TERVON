"""Pattern rules: tree-sitter queries run over a parsed file (the code is never run).

A rule's query captures the reported node as `@hit`; its #eq? and #any-of? predicates match
names (tests pin that they filter in the pinned tree-sitter). Optional captures checked here:
- `@nonliteral`: the match is dropped when this node (a keyword argument's value) is a plain
  literal: no identifier inside, not counting attribute names (`'a {}'.format('b')`);
- `@callee`: with `calls` set, the callee's dotted name, after the file's Resolver (import
  aliases), must be one of `calls`; a pattern without `@callee` raises KeyError unless the rule
  sets `callee_optional` (then that pattern is not name-checked).
- `@n`: with `names` set, only matches whose `@n` text is one of `names` reach the rule; the
  others are not examined or counted for it. Rules with the same query share one pattern in
  the walk (one query for many rules that each take some of its names, say every call).
`exempt(hit, source, resolve)` may drop a match. With `words` set, the rule is only run on a
file whose bytes contain one of them (every match needs one: a name the query looks for).

All the rules a file needs, and the resolver's patterns, run as one query (one walk of the
tree). Bounds: matches start at most MAX_DEPTH levels deep (a file with deeper code is counted
as `too_deep`); the query runs with a progress callback that halts it once the budget's deadline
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
from functools import cache
from typing import NamedTuple

import tree_sitter

from tervon.engines.codebase.budget import Budget, SkipReason
from tervon.engines.codebase.files import HIDDEN, clean_text
from tervon.engines.codebase.parsers import get_parser
from tervon.engines.codebase.secrets import RawHit, scan_secrets

MAX_HITS = 20  # kept hits per rule per file
MAX_EXAMINED = 1000  # matches examined per rule per file, kept or dropped
SNIPPET = 200
_WALK = 2000  # nodes looked at to tell a literal; past it the node counts as non-literal
_LONG = 100  # a hit this many bytes into its line is shown from the hit
_SECRET_LINE = "(line not shown: it may hold a secret)"
_SECRET_WINDOW = 4096  # bytes of the line checked for secrets (a longer token past it is not)
_NAMES = {"identifier", "this", "super", "shorthand_property_identifier"}  # values, not literals
_DOTTED = re.compile(r"[^\W\d]\w*(?:\.[^\W\d]\w*)*")
# Matches start at most this deep: tree-sitter keeps query depths in 16 bits, and past 65,535
# levels it loses matches and slows down sharply (a 700 KB JavaScript file of `[f(), ` took
# 33 s for one query). A file with deeper code is counted as too_deep.
MAX_DEPTH = 60_000

Node = tree_sitter.Node
Resolve = Callable[[str], str]
Exempt = Callable[[Node, bytes, Resolve], bool]


class PatternRule(NamedTuple):
    rule_id: str
    language: str
    query: str
    calls: frozenset[str] = frozenset()
    exempt: Callable[[Node, bytes, Resolve], bool] | None = None
    words: tuple[str, ...] = ()
    callee_optional: bool = False  # some of the query's patterns have no @callee (not checked)
    names: frozenset[str] = frozenset()  # the @n texts this rule takes from a shared query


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

    cursor = tree_sitter.QueryCursor(compiled(language, query))
    cursor.set_max_start_depth(MAX_DEPTH)
    matches = cursor.matches(node, progress_callback=progress)
    return None if halted else matches


ITEMS = 2000  # list items (arguments, pairs, elements) one check reads; the rest are counted


def named_items(node: Node | None, budget: Budget) -> list[Node]:
    """The node's named children other than comments, in one cursor walk. Past ITEMS the rest
    are not read: counted once as rule_cap (some may hold what the check looks for)."""
    out: list[Node] = []
    cursor = node.walk() if node is not None else None
    more = cursor is not None and cursor.goto_first_child()
    while more and cursor is not None:
        child = cursor.node
        if child is not None and child.is_named and "comment" not in child.type:
            if len(out) == ITEMS:
                budget.skip(SkipReason.RULE_CAP)
                break
            out.append(child)
        more = cursor.goto_next_sibling()
    return out


FILE_STEPS = 50_000  # tree nodes one file's checks may look at; the rest counted as rule_cap


class FileSteps:
    """One file's checks: its budget, tree root and the tree nodes they may still look at."""

    def __init__(self, root: Node, source: bytes, budget: Budget) -> None:
        self.root, self.source, self.budget = root, source, budget
        self.steps = FILE_STEPS

    def step(self) -> bool:
        """Takes one node from the file's allowance; False (counted once per check) past it."""
        if self.steps == 0:
            self.budget.skip(SkipReason.RULE_CAP)
            return False
        self.steps -= 1
        return True


def holds(
    f: FileSteps,
    node: Node | None,
    test: Callable[[Node], bool],
    skip: frozenset[str] = frozenset(),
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


def kind_exempt(
    cache: dict[tuple[int, int], int], kind: Callable[[Node, bytes], int], want: int
) -> Exempt:
    """For two rules on one query (say, any origin with and without credentials): keeps a hit
    whose kind is `want`. The kind is worked out once per node and file (`cache` is the file's)."""

    def exempt(hit: Node, source: bytes, _resolve: Resolve) -> bool:
        key = (hit.start_byte, hit.end_byte)
        if key not in cache:
            cache[key] = kind(hit, source)
        return cache[key] != want

    return exempt


def text(node: Node, source: bytes) -> bytes:
    return source[node.start_byte : node.end_byte]


# A whole part of a snake_case or camelCase name (`csrf_token`, `makeToken`; not `tokenize`).
_SECRET_NAME = re.compile(
    rb"(?:^|_)(?:tokens?|secrets?|passw[a-z0-9]*|nonces?|salts?|api_?keys?)(?:_|$)"
)
_CAMEL = re.compile(rb"([a-z0-9])([A-Z])")


def secret_name(name: bytes) -> bool:
    """Whether a whole part of the name (its first 200 bytes) is token, secret, passw...,
    nonce, salt or api_key (also plural)."""
    return bool(_SECRET_NAME.search(_CAMEL.sub(rb"\1_\2", name[:200]).lower()))


def deeper_than(root: Node, limit: int) -> bool:
    """Whether any node lies more than `limit` levels below `root`. A subtree with too few
    nodes to reach that deep is never entered, so most files are not walked at all."""
    if root.descendant_count <= limit:
        return False
    cursor = root.walk()
    depth = 0
    while True:
        if depth > limit:
            return True
        node = cursor.node
        big = node is not None and node.descendant_count > limit - depth
        if big and cursor.goto_first_child():
            depth += 1
            continue
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                return False
            depth -= 1


def dotted(source: bytes, node: Node | None) -> str:
    """The node's text as a dotted name (`os.path.join`), or "" if it is not one."""
    if node is None or node.end_byte - node.start_byte > 200:
        return ""
    text = re.sub(r"\s+", "", source[node.start_byte : node.end_byte].decode("utf-8", "replace"))
    text = text.replace("?.", ".")  # JavaScript optional chaining: `cp?.exec` is `cp.exec`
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
        if current.type in _NAMES:
            return False
        if current.type == "attribute":  # `'a'.strip`: the attribute's own name is not a value
            stack.extend(n for n in (current.child_by_field_name("object"),) if n is not None)
            continue
        stack.extend(current.children)
    return False


def _snippet(source: bytes, start: int) -> str:
    line_start = source.rfind(b"\n", 0, start) + 1
    if start - line_start > _LONG:
        line_start = start
    end = source.find(b"\n", line_start, line_start + _SECRET_WINDOW)
    line = source[line_start : end if end >= 0 else line_start + _SECRET_WINDOW]
    raw = line.decode("utf-8", "replace")
    # Checked on the line past the cut, raw and without hidden characters: if in doubt, hide.
    dropped = "".join(c for c in raw if unicodedata.category(c) not in HIDDEN)
    if scan_secrets("", raw) or (dropped != raw and scan_secrets("", dropped)):
        return _SECRET_LINE
    return clean_text(raw, SNIPPET)


MAX_COMBINED = 16  # word-filtered rule sets compiled per process; past it, all the rules run
_COMBINED: dict[tuple[str, tuple[str, ...]], tuple[str, tuple[int, ...]]] = {}


def _combined(language: str, queries: tuple[str, ...]) -> tuple[str, tuple[int, ...]]:
    """The queries as one (one walk of the tree), and each pattern's query index."""
    key = (language, queries)
    if key not in _COMBINED:
        owner: list[int] = []
        for i, query in enumerate(queries):
            owner += [i] * compiled(language, query).pattern_count
        _COMBINED[key] = "\n".join(queries), tuple(owner)
    return _COMBINED[key]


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
    every = [rule for rule in rules if rule.language == language]
    rules = [r for r in every if not r.words or any(w.encode() in source for w in r.words)]
    if not rules:
        return []
    first = (resolver.query,) if resolver else ()
    if (language, first + tuple(dict.fromkeys(r.query for r in rules))) not in _COMBINED and (
        len(_COMBINED) >= MAX_COMBINED
    ):
        rules = every  # bounds what crafted files can make this process compile
    queries = tuple(dict.fromkeys(rule.query for rule in rules))  # a shared query once
    takers: list[list[int]] = [[] for _ in queries]  # the rules each query's matches go to
    for r, rule in enumerate(rules):
        takers[queries.index(rule.query)].append(r)
    query, owner = _combined(language, first + queries)
    matches = _bounded_matches(language, query, tree.root_node, budget)
    if matches is None:
        budget.skip(SkipReason.DEADLINE)
        return []
    if deeper_than(tree.root_node, MAX_DEPTH):
        budget.skip(SkipReason.TOO_DEEP)
    shift = len(first)  # owner index of the first rule
    resolve: Resolve = str
    if resolver:
        resolve = resolver.build([caps for p, caps in matches if owner[p] < shift], source)
    lines: list[set[int]] = [set() for _ in rules]
    examined = [0] * len(rules)
    found: list[RawHit] = []
    for pattern, caps in matches:
        q = owner[pattern] - shift
        if q < 0:
            continue
        if budget.expired():  # the checks below are bounded per match, not per file
            budget.skip(SkipReason.DEADLINE)
            break
        name: str | None = None  # the match's @n text, read once for the rules with names
        for r in takers[q]:
            rule = rules[r]
            if rule.names:
                if name is None:
                    n = caps.get("n")
                    name = text(n[0], source).decode("utf-8", "replace") if n else ""
                if name not in rule.names:
                    continue  # another rule's name in a shared query: not this rule's match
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
            # A pattern without @callee is a KeyError (a typo fails loudly) unless marked so.
            if rule.calls:
                callee = caps.get("callee") if rule.callee_optional else caps["callee"]
                if callee and full_name(source, callee[0], resolve) not in rule.calls:
                    continue
            if rule.exempt is not None and rule.exempt(hit, source, resolve):
                continue
            lines[r].add(line)
            found.append(RawHit(rule.rule_id, line, _snippet(source, hit.start_byte)))
    return sorted(found, key=lambda h: h.line)
