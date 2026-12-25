#!/usr/bin/env python3
"""Synthetic evaluation of the TERVON codebase engine. Every number it prints comes from a
SYNTHETIC corpus (backend/tests/engines/codebase/corpus/: hand-written snippets, invented for
this evaluation, not from any real project), and every output line says so.

Per rule: vulnerable snippets, detected, missed; clean (near-miss) snippets, false hits. Each
snippet is run through the real engine as a one-file repository (the file at src/<name>); a
rule with a lowered .test_path twin is also run with the same snippets at tests/<name>. Then false
positives per 1,000 functions on the clean corpus (every non-summary finding in a clean snippet
counts; functions are counted with tree-sitter, FUNCTION_NODES below), and the wall time and
peak memory of one 1000-file synthetic repository (under 50 MB) built from the corpus, run in
the strict child (Linux only; elsewhere that line says it was not run).

Offline: it reads the corpus and runs the engine, never fetches anything. Run from the repo root:

    uv run --project backend python scripts/eval_codebase.py [--no-strict]
"""

import argparse
import io
import resource
import sys
import time
import zipfile
from collections.abc import Iterator
from pathlib import Path

from tervon.engines.base import AnalysisInput
from tervon.engines.codebase import CodebaseEngine
from tervon.engines.codebase.files import classify
from tervon.engines.codebase.parsers import parse
from tervon.engines.codebase.rules import RULES
from tervon.intake.types import InputType

CORPUS = Path(__file__).resolve().parent.parent / "backend/tests/engines/codebase/corpus"
# The corpus writes provider prefixes as markers so no file in the repository holds a full
# token shape; the SYNTHETIC values are assembled here from split strings.
MARKERS = {
    "@AWSKEY@": "AK" + "IA",
    "@GHP@": "gh" + "p_",
    "@GHPAT@": "github" + "_pat_",
    "@XOXB@": "xo" + "xb-",
    "@XOXP@": "xo" + "xp-",
    "@SKLIVE@": "sk" + "_live_",
    "@SKTEST@": "sk" + "_test_",
    "@PKLIVE@": "pk" + "_live_",
    "@AIZA@": "AI" + "za",
    "@EYJ@": "ey" + "J",
    "@BEGIN@": "-----" + "BEGIN ",
}
_JS = {
    "function_declaration",
    "function_expression",
    "generator_function_declaration",
    "generator_function",
    "arrow_function",
    "method_definition",
}
FUNCTION_NODES = {  # named tree-sitter node types counted as one function each
    "python": {"function_definition", "lambda"},
    "javascript": _JS,
    "typescript": _JS,
    "java": {
        "method_declaration",
        "constructor_declaration",
        "compact_constructor_declaration",
        "lambda_expression",
    },
    "c": {"function_definition"},
    "cpp": {"function_definition", "lambda_expression"},
    "go": {"function_declaration", "method_declaration", "func_literal"},
    "php": {"function_definition", "method_declaration", "anonymous_function", "arrow_function"},
    "ruby": {"method", "singleton_method", "lambda"},
    "rust": {"function_item", "closure_expression"},
}
MIN_VARIANTS = 3
MB = 1_000_000
BIG_FILES = 1000
BIG_FILE_BYTES = 49_900  # 1000 files, at most 49.9 MB: under the 50 MB archive limit


def say(text: str) -> None:
    print(f"[synthetic] {text}")


def load(corpus: Path = CORPUS) -> dict[str, dict[str, list[tuple[str, bytes]]]]:
    """rule id -> {"vulnerable": [(name, data)], "clean": [...]}, markers expanded."""
    out: dict[str, dict[str, list[tuple[str, bytes]]]] = {}
    for folder in sorted(p for p in corpus.iterdir() if p.is_dir() and not p.name.startswith(".")):
        groups: dict[str, list[tuple[str, bytes]]] = {"vulnerable": [], "clean": []}
        for path in sorted(folder.iterdir()):
            if path.name.startswith("."):  # .DS_Store and other hidden files are not snippets
                continue
            text = path.read_text()
            for marker, value in MARKERS.items():
                text = text.replace(marker, value)
            groups[path.name.split("_", 1)[0]].append((path.name, text.encode()))
        out[folder.name] = groups
    return out


def _zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _item(data: bytes) -> AnalysisInput:
    return AnalysisInput(InputType.REPOSITORY, "synthetic.zip", data, ())


def findings(path: str, data: bytes) -> list[str]:
    """Rule ids of the engine's non-summary findings for a one-file repository."""
    result = CodebaseEngine().analyze(_item(_zip({path: data})))
    return [f.rule_id or "" for f in result.findings if not (f.rule_id or "").startswith("code.")]


def count_functions(path: str, data: bytes) -> int:
    language = classify(path, len(data), frozenset()).language
    if language is None:
        return 0
    types = FUNCTION_NODES[language]
    stack, n = [parse(language, data).root_node], 0
    while stack:
        node = stack.pop()
        n += node.is_named and node.type in types
        stack.extend(node.children)
    return n


def evaluate(corpus: dict[str, dict[str, list[tuple[str, bytes]]]]) -> Iterator[str]:
    summaries = [r for r in RULES if r.startswith("code.")]
    twins = {r for r in RULES if r.endswith(".test_path")}
    missing = set(RULES) - set(summaries) - twins - set(corpus)
    if missing or any(r.removesuffix(".test_path") not in corpus for r in twins):
        raise SystemExit(f"rules without a corpus: {sorted(missing)}")
    for rule, groups in corpus.items():
        if rule not in RULES or any(len(groups[g]) < MIN_VARIANTS for g in groups):
            raise SystemExit(f"bad corpus folder: {rule}")
    yield "rule | vulnerable | detected | missed | clean | false hits | missed or hit files"
    clean_hits = functions = 0
    totals = [0, 0, 0, 0]
    for rule in sorted(corpus) + sorted(twins):
        base = rule.removesuffix(".test_path")
        folder = "tests" if rule in twins else "src"
        groups = corpus[base]
        where = f"repo/{folder}"  # the engine drops the one top folder, leaving src/ or tests/
        missed = [n for n, d in groups["vulnerable"] if rule not in findings(f"{where}/{n}", d)]
        false = []
        for name, data in groups["clean"]:
            hits = findings(f"{where}/{name}", data)
            if rule in hits:
                false.append(name)
            if rule not in twins:
                clean_hits += len(hits)
                functions += count_functions(f"src/{name}", data)
        v, c = len(groups["vulnerable"]), len(groups["clean"])
        row = (v, v - len(missed), c, len(false))
        totals = [t + x for t, x in zip(totals, row, strict=True)]
        files = ", ".join([f"missed {n}" for n in missed] + [f"hit {n}" for n in false]) or "-"
        yield f"{rule} | {v} | {v - len(missed)} | {len(missed)} | {c} | {len(false)} | {files}"
    v, d, c, f = totals
    yield f"all {len(corpus) + len(twins)} rules | {v} | {d} | {v - d} | {c} | {f} |"
    for rule in summaries:
        yield f"{rule}: not evaluated: summary rule"
    rate = 1000 * clean_hits / functions if functions else 0.0
    yield (
        f"false positives per 1,000 functions on the clean corpus: {rate:.1f} "
        f"({clean_hits} findings of any rule in {functions} functions)"
    )
    node_types = "; ".join(f"{k}: {', '.join(sorted(v))}" for k, v in FUNCTION_NODES.items())
    yield f"functions counted with tree-sitter node types: {node_types}"


def big_repository(corpus: dict[str, dict[str, list[tuple[str, bytes]]]]) -> dict[str, bytes]:
    """1000 files of whole repeats of the corpus snippets (vulnerable and clean, in turn)."""
    snippets = [
        (f"{rule}/{name}", data)
        for rule in sorted(corpus)
        for group in ("vulnerable", "clean")
        for name, data in corpus[rule][group]
    ]
    files = {}
    for i in range(BIG_FILES):
        name, data = snippets[i % len(snippets)]
        files[f"src/{i:04d}/{name}"] = data * (BIG_FILE_BYTES // len(data))
    assert sum(len(d) for d in files.values()) <= 50 * MB
    return files


def strict_run(files: dict[str, bytes]) -> Iterator[str]:
    size = sum(len(d) for d in files.values())
    what = f"{len(files)}-file, {size / MB:.1f} MB synthetic repository"
    if sys.platform != "linux":
        yield f"{what}: strict child not run (strict isolation needs Linux)"
        return
    from tervon.workers.isolation import run_isolated

    data = _zip(files)
    t0 = time.perf_counter()
    result = run_isolated("codebase", _item(data), 30, 512 * MB, "strict")
    wall = time.perf_counter() - t0
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss * 1024  # KiB on Linux
    by_rule = {f.rule_id: f.evidence for f in result.findings}
    yield (
        f"{what} in the strict child (512 MB, 30 s; {_arch()}): {wall:.2f} s wall, "
        f"peak RSS {peak / MB:.1f} MB, {len(result.findings)} findings listed"
    )
    yield f"  code.truncated: {by_rule.get('code.truncated', '-')}"


def _arch() -> str:
    import platform

    return f"{platform.system()} {platform.machine()}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--no-strict", action="store_true", help="skip the strict-child run")
    args = parser.parse_args(argv)
    corpus = load()
    say("TERVON codebase engine, evaluation on a SYNTHETIC hand-written corpus")
    for line in evaluate(corpus):
        say(line)
    if not args.no_strict:
        for line in strict_run(big_repository(corpus)):
            say(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
