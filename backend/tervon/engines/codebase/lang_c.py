"""C and C++ pattern rules (rule text lives in rules.py). .c and .h files use the C grammar,
.cpp/.cc/.cxx/.hpp/.hh/.hxx files and a .h file next to a .cpp, .cc or .hpp file the C++ one
(files.py decides).

A function is matched by its name as written in the call: `gets(...)`, and in C++ also
`std::gets(...)` and `::gets(...)`; a function of your own with the same name counts, members
(`s.system(c)`) and other namespaces do not. A "written-out" argument is a string literal,
literals joined side by side (also with a macro between them, `"%" PRIu64 "\\n"`) or NULL.
NOT detected: macros are not expanded (`#define COPY strcpy`), calls through a pointer or in
parentheses (`(gets)(b)`), escapes in a scanf format (`"%\\x73"`) and, in C++, a scanf format
joined with a macro (`"%" SCNd64`, which the C++ grammar reads as a syntax error), a format or
command held in a variable or built on an earlier line, functions not listed (vprintf,
snprintf's format, dprintf, the wide-character and v* scanf forms, the exec family).
Known false positives: strcpy, strcat, stpcpy, wcscpy, sprintf, vsprintf, gets, tmpnam,
tempnam and mktemp are reported on every call, whatever the sizes; a translated format
(`printf(gettext("x"))`) counts as not written out; code in every preprocessor branch is read,
also under `#if 0`.
"""

import re
from collections.abc import Callable
from functools import partial

import tree_sitter

from tervon.engines.codebase.budget import Budget
from tervon.engines.codebase.patterns import Node, PatternRule, Resolve, run_rules
from tervon.engines.codebase.secrets import RawHit

_STRINGS = {"string_literal", "concatenated_string", "raw_string_literal"}
_WRITTEN_OUT = _STRINGS | {"null"}
# One conversion: %% (a percent sign) or %[*][width][m][length]<letter or [>. A %s or %[ with
# no *, width or m (which allocates) writes as much as the input holds.
_CONVERSION = re.compile(rb"%(?:%|(\*?)(\d*)(m?)(?:hh|ll|[hljztLq])?([A-Za-z\[]))")


def _calls(names: str, language: str) -> str:
    """Calls to `names` as written; in C++ also `std::name` and `::name`."""
    quoted = " ".join(f'"{n}"' for n in names.split())
    forms = ["(identifier) @name"]
    if language == "cpp":
        forms += [
            "(qualified_identifier !scope name: (identifier) @name)",
            "(qualified_identifier scope: (namespace_identifier) @ns name: (identifier) @name"
            ' (#eq? @ns "std"))',
        ]
    return "\n".join(
        f"(call_expression function: {form} (#any-of? @name {quoted})) @hit" for form in forms
    )


def _name(hit: Node, source: bytes) -> bytes:
    function = hit.child_by_field_name("function")
    if function is not None and function.type == "qualified_identifier":
        function = function.child_by_field_name("name")
    return b"" if function is None else source[function.start_byte : function.end_byte]


def _argument(hit: Node, position: int) -> Node | None:
    """The call's argument at `position` (0-based), comments skipped, in one cursor walk.
    tree-sitter-cpp reads `"a" MACRO` as an ERROR node holding the string, then the rest: the
    ERROR node stands for that argument."""
    args = hit.child_by_field_name("arguments")
    cursor = args.walk() if args is not None else None
    more = cursor is not None and cursor.goto_first_child()
    seen = 0
    while more and cursor is not None:
        node = cursor.node
        if node is not None and node.is_named and node.type != "comment":
            if seen == position:
                return node
            seen += 1
        more = cursor.goto_next_sibling()
    return None


def _written_out(node: Node | None) -> bool:
    if node is None or node.type in _WRITTEN_OUT:
        return True
    first = node.named_child(0) if node.type == "ERROR" else None
    return first is not None and first.type == "string_literal"


def _not_reported(at: dict[bytes, int], hit: Node, source: bytes, _resolve: Resolve) -> bool:
    """Kept only when the command or format argument is not written out (a missing one is
    nothing to report)."""
    return _written_out(_argument(hit, at[_name(hit, source)]))


def _text(node: Node, source: bytes) -> bytes:
    """A string literal's contents, or its literal parts' contents joined (macros left out)."""
    parts = [node] if node.type == "string_literal" else node.named_children
    out = []
    for part in parts:
        if part.type == "string_literal":
            raw = source[part.start_byte : part.end_byte]
            out.append(raw[raw.find(b'"') + 1 : -1])
    return b"".join(out)


def _bounded_scanf(at: dict[bytes, int], hit: Node, source: bytes, _resolve: Resolve) -> bool:
    """Kept only when the format is written out and has a %s or %[ with no width."""
    fmt = _argument(hit, at[_name(hit, source)])
    if fmt is None or fmt.type not in _STRINGS - {"raw_string_literal"}:
        return True
    return not any(
        not star and not width and not alloc and conv in (b"s", b"[")
        for star, width, alloc, conv in (
            m.groups() for m in _CONVERSION.finditer(_text(fmt, source))
        )
    )


_FORMAT_AT = {b"printf": 0, b"fprintf": 1, b"syslog": 1}
_COMMAND_AT = {b"system": 0, b"popen": 0}
_SCANF_AT = {b"scanf": 0, b"fscanf": 1, b"sscanf": 1}


def _rule(
    rule_id: str,
    names: str,
    language: str,
    exempt: Callable[[Node, bytes, Resolve], bool] | None = None,
) -> PatternRule:
    query = _calls(names, language)
    return PatternRule(rule_id, language, query, exempt=exempt, words=tuple(names.split()))


def _rules(language: str) -> tuple[PatternRule, ...]:
    return (
        _rule("c.gets", "gets", language),
        _rule("c.strcpy_strcat", "strcpy strcat stpcpy wcscpy", language),
        _rule("c.sprintf", "sprintf vsprintf", language),
        _rule(
            "c.scanf_unbounded", "scanf fscanf sscanf", language, partial(_bounded_scanf, _SCANF_AT)
        ),
        _rule("c.system_popen", "system popen", language, partial(_not_reported, _COMMAND_AT)),
        _rule(
            "c.printf_format_string",
            "printf fprintf syslog",
            language,
            partial(_not_reported, _FORMAT_AT),
        ),
        _rule("c.tmpnam_mktemp", "tmpnam tempnam mktemp", language),
    )


RULES = _rules("c") + _rules("cpp")


def scan(language: str, tree: tree_sitter.Tree, source: bytes, budget: Budget) -> list[RawHit]:
    return run_rules(language, tree, source, RULES, budget)
