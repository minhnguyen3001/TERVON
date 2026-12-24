"""The pattern-rule framework: bounded tree-sitter queries, caps, snippets and parse errors.
All sources are synthetic and only parsed."""

import io
import time
import zipfile

from pytest import MonkeyPatch

from tervon.engines.base import AnalysisInput
from tervon.engines.codebase import CodebaseEngine
from tervon.engines.codebase.budget import Budget
from tervon.engines.codebase.lang_java import scan as scan_java
from tervon.engines.codebase.lang_javascript import scan as scan_javascript
from tervon.engines.codebase.lang_python import scan as scan_python
from tervon.engines.codebase.parsers import parse
from tervon.engines.codebase.patterns import (
    MAX_DEPTH,
    MAX_HITS,
    PatternRule,
    deeper_than,
    run_rules,
)
from tervon.intake.types import InputType

CALL_X = PatternRule(
    "py.eval_exec", "python", '(call function: (identifier) @f (#eq? @f "x")) @hit'
)


def _run(source: bytes, rules: list[PatternRule], budget: Budget) -> list[tuple[str, int, str]]:
    tree = parse("python", source)
    return [
        (h.rule_id, h.line, h.snippet) for h in run_rules("python", tree, source, rules, budget)
    ]


def test_run_rules_respects_cap_and_budget() -> None:
    budget = Budget(60)
    out = _run(b"x()\n" * 50, [CALL_X], budget)
    assert len(out) == MAX_HITS == 20 and out[0] == ("py.eval_exec", 1, "x()")
    assert budget.skipped == {"rule_cap": 30}

    expired = Budget(0)  # the query is halted at once: nothing reported, the file counted
    assert _run(b"x()\n" * 50, [CALL_X], expired) == []
    assert expired.skipped == {"deadline": 1}

    other = PatternRule("py.eval_exec", "javascript", "(call_expression) @hit")
    assert _run(b"x()\n", [other], Budget(60)) == []  # a rule for another language is not run


def test_snippet_is_the_line_trimmed_without_control_or_bidi_characters() -> None:
    source = b"  x(1)  # \xe2\x80\xae evil \x1b[31m" + b"a" * 300 + b"\n"
    ((_, line, snippet),) = _run(source, [CALL_X], Budget(60))
    assert line == 1 and len(snippet) == 200
    assert snippet.startswith("x(1)  #") and "‮" not in snippet and "\x1b" not in snippet


def test_snippet_holding_a_secret_is_not_shown() -> None:
    source = b'x("AKIAABCDEFGHIJKLMNOP")\n'
    ((_, _, snippet),) = _run(source, [CALL_X], Budget(60))
    assert "AKIA" not in snippet and snippet == "(line not shown: it may hold a secret)"


def _zip(files: dict[str, bytes]) -> AnalysisInput:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return AnalysisInput(InputType.REPOSITORY, "repo.zip", buf.getvalue(), ())


def test_syntax_error_file_still_scanned_and_counted() -> None:
    repo = {"app/bad.py": b"import os\ndef f(:\n    pass\nos.system(cmd)\n"}
    findings = CodebaseEngine().analyze(_zip(repo)).findings
    hits = [(f.rule_id, f.file_path, f.line_start, f.evidence) for f in findings if f.file_path]
    assert hits == [("py.os_system", "bad.py", 4, "os.system(cmd)")]  # top folder stripped
    truncated = next(f for f in findings if f.rule_id == "code.truncated")
    assert truncated.evidence == "Skipped: parse_error 1"


def test_engine_reports_python_findings_with_pinned_text() -> None:
    repo = {"src/‮app.py": b"import yaml\nyaml.load(text)\n", "src/ok.py": b"print(1)\n"}
    (hit,) = [f for f in CodebaseEngine().analyze(_zip(repo)).findings if f.file_path]
    assert (hit.rule_id, hit.file_path, hit.line_start, hit.line_end) == (
        "py.yaml_unsafe_load",
        "app.py",  # top folder stripped, the bidi override dropped
        2,
        2,
    )
    assert hit.cwe == "CWE-502" and hit.confidence is None and hit.evidence == "yaml.load(text)"


class _ExpiresAfter(Budget):
    """A budget whose deadline passes after `calls` checks (to halt a query part-way)."""

    def __init__(self, calls: int) -> None:
        super().__init__(60)
        self.calls = calls

    def expired(self) -> bool:
        self.calls -= 1
        return self.calls < 0


def test_query_halted_part_way_reports_nothing_and_counts_the_file() -> None:
    budget = _ExpiresAfter(3)
    assert _run(b"x()\n" * 20_000, [CALL_X], budget) == []
    assert budget.skipped == {"deadline": 1}


def test_hostile_python_files_in_one_repository() -> None:
    repo = {
        "many.py": b"import os\n" + b"os.system(x)\n" * 10_000,
        "deep.py": b"eval(y)\n" + b"(" * 10_000,  # unclosed: an ERROR tree
        "nested.py": b"x = " + b"[" * 10_000 + b"]" * 10_000 + b"\n",
        "long.py": b"x = 1; " * 100_000 + b"eval(y)\n",
        "bad.py": b"def f(:\n  eval(z)\n",
    }
    findings = CodebaseEngine().analyze(_zip(repo)).findings
    hits = [(f.rule_id, f.file_path) for f in findings if f.file_path]
    assert hits.count(("py.os_system", "many.py")) == 20
    assert ("py.eval_exec", "long.py") in hits and ("py.eval_exec", "bad.py") in hits
    assert ("py.eval_exec", "deep.py") in hits  # an ERROR tree: what parsed is still checked
    truncated = next(f for f in findings if f.rule_id == "code.truncated")
    # long.py and nested.py have a line past 10,000 characters (secrets scan); deep.py and
    # bad.py have syntax errors.
    assert truncated.evidence == "Skipped: long_line 2, parse_error 2, rule_cap 9980"


def test_deadline_while_checking_matches_keeps_what_was_found_and_counts_the_file() -> None:
    counter = _ExpiresAfter(10**9)
    assert len(_run(b"x()\n" * 10, [CALL_X], counter)) == 10
    query_checks = 10**9 - counter.calls - 10  # one check per match after the query
    budget = _ExpiresAfter(query_checks + 3)
    assert [line for _, line, _ in _run(b"x()\n" * 10, [CALL_X], budget)] == [1, 2, 3]
    assert budget.skipped == {"deadline": 1}


def test_secret_across_the_snippet_cut_hides_the_line() -> None:
    generic = b"x(a);" + b" " * 160 + b"password='Zx9fK2mQ8vLp4RtWabcdefgh1234'\n"
    typed = b"x(a);" + b" " * 185 + b"AKIAABCDEFGHIJKLMNOP\n"  # the key is cut mid-token at 200
    for source in (generic, typed):
        ((_, _, snippet),) = _run(source, [CALL_X], Budget(60))
        assert snippet == "(line not shown: it may hold a secret)"


def test_combined_queries_compiled_per_process_are_bounded(monkeypatch: MonkeyPatch) -> None:
    from itertools import combinations

    from tervon.engines.codebase import patterns
    from tervon.engines.codebase.lang_python import RULES as PY_RULES

    monkeypatch.setattr(patterns, "_COMBINED", {})  # other tests' files filled it already

    words = [r.words[0] for r in PY_RULES]
    for n in range(1, 4):
        for subset in combinations(words, n):  # 175 different word subsets
            source = ("\n".join(f"{w}()" for w in subset) + "\n").encode()
            run_rules("python", parse("python", source), source, PY_RULES, Budget(60))
    assert len(patterns._COMBINED) <= patterns.MAX_COMBINED + 1


def test_a_calls_rule_pattern_without_callee_fails_unless_marked() -> None:
    import pytest

    typo = PatternRule(
        "py.eval_exec", "python", "(call function: (identifier) @calle) @hit", frozenset({"x"})
    )
    with pytest.raises(KeyError):
        _run(b"x()\n", [typo], Budget(60))
    marked = typo._replace(callee_optional=True)
    assert [r[0] for r in _run(b"x()\n", [marked], Budget(60))] == ["py.eval_exec"]


def test_deeper_than_finds_a_deep_node_and_skips_small_subtrees() -> None:
    tree = parse("python", b"x = " + b"[" * 50 + b"]" * 50 + b"\n" + b"y = 1\n" * 1000)
    assert deeper_than(tree.root_node, 40) and not deeper_than(tree.root_node, 200)
    flat = parse("python", b"y = 1\n" * 30_000)
    assert flat.root_node.descendant_count > 100_000
    t0 = time.perf_counter()
    assert not deeper_than(flat.root_node, MAX_DEPTH)
    assert time.perf_counter() - t0 < 1  # few subtrees are big enough to be entered


def test_code_past_max_depth_is_counted_and_the_query_stays_fast() -> None:
    # tree-sitter keeps query depths in 16 bits: past 65,535 levels it lost matches and this
    # 700 KB file took 33 s for one query. Matches now start at most MAX_DEPTH levels deep.
    n = 70_000
    data = b"eval(x);\nx = " + b"[eval(a), " * n + b"1" + b"]" * n + b";\n"
    budget = Budget(60)
    t0 = time.perf_counter()
    hits = scan_javascript("javascript", parse("javascript", data), data, budget)
    assert time.perf_counter() - t0 < 5
    assert [h.line for h in hits] == [1, 2]
    assert budget.skipped["too_deep"] == 1
    nest = b"new Object() { void m() { "
    java = b"class A { void z() {\n" + nest * 30_000 + b"new Random();" + b" } };" * 30_000
    java += b" } }\nclass B { void m() { new Random(); } }\n"
    budget = Budget(60)
    t0 = time.perf_counter()
    hits = scan_java(parse("java", java), java, budget)  # 930 KB; took 15.8 s
    assert time.perf_counter() - t0 < 5
    assert [h.line for h in hits] == [3] and budget.skipped == {"too_deep": 1}  # not past it


def test_a_match_just_under_max_depth_is_found_and_just_over_is_counted() -> None:
    def scan_nested(n: int) -> tuple[list[str], dict[str, int]]:
        data = b"x = " + b"[" * n + b"eval(a)" + b"]" * n + b"\n"
        budget = Budget(60)
        hits = scan_python(parse("python", data), data, budget)
        return [h.rule_id for h in hits], dict(budget.skipped)

    assert scan_nested(MAX_DEPTH - 10) == (["py.eval_exec"], {})  # the call is 59,994 deep
    assert scan_nested(MAX_DEPTH + 5) == ([], {"too_deep": 1})  # lost, and counted


def test_rules_sharing_a_query_take_only_their_names() -> None:
    # One pattern in the walk for both rules; each takes the calls named in its `names`, and
    # the other rule's matches are neither examined nor counted against its caps.
    query = '(call function: (identifier) @n (#any-of? @n "x" "y")) @hit'
    x = PatternRule("py.eval_exec", "python", query, names=frozenset({"x"}))
    y = PatternRule("py.os_system", "python", query, names=frozenset({"y"}))
    budget = Budget(60)
    out = _run(b"y()\n" * 2_000 + b"x()\n", [x, y], budget)
    assert out[0] == ("py.os_system", 1, "y()") and out[-1] == ("py.eval_exec", 2_001, "x()")
    assert len(out) == 21 and budget.skipped == {"rule_cap": 1_980}
