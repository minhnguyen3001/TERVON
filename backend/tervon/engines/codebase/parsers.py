"""tree-sitter parsers for the supported languages, one per language, cached per process.

Parsing is pure C over the bytes given: no threads, no files, no network, so it runs inside the
strict engine child (seccomp filter, RLIMIT_AS, RLIMIT_NPROC=0).
"""

from collections.abc import Callable
from functools import cache

import tree_sitter
import tree_sitter_c
import tree_sitter_cpp
import tree_sitter_go
import tree_sitter_java
import tree_sitter_javascript
import tree_sitter_python
import tree_sitter_typescript

_GRAMMARS: dict[str, Callable[[], object]] = {
    "python": tree_sitter_python.language,
    "javascript": tree_sitter_javascript.language,
    "typescript": tree_sitter_typescript.language_typescript,
    "java": tree_sitter_java.language,
    "c": tree_sitter_c.language,
    "cpp": tree_sitter_cpp.language,
    "go": tree_sitter_go.language,
}
LANGUAGES = tuple(_GRAMMARS)


@cache
def get_parser(language: str) -> tree_sitter.Parser:
    if language not in _GRAMMARS:
        raise ValueError("unsupported language")
    return tree_sitter.Parser(tree_sitter.Language(_GRAMMARS[language]()))


def parse(language: str, source: bytes) -> tree_sitter.Tree:
    return get_parser(language).parse(source)
