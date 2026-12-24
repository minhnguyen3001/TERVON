import pytest
from eval_codebase import CORPUS, MARKERS, count_functions, main


def test_every_output_line_says_synthetic(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--no-strict"]) == 0  # also checks every rule has at least 3 + 3 snippets
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) > 60 and all(line.startswith("[synthetic] ") for line in lines)


def test_every_corpus_file_is_labelled_and_holds_no_token_prefix() -> None:
    files = [p for p in CORPUS.rglob("*") if p.is_file()]
    assert len(files) >= 6 * 48
    for path in files:
        text = path.read_text()
        assert "SYNTHETIC evaluation snippet" in text.splitlines()[0]
        assert not any(value in text for value in MARKERS.values()), path.name


def test_functions_are_counted_with_tree_sitter() -> None:
    python = b"def f():\n    g = lambda: 1\n\n\nclass A:\n    def m(self):\n        pass\n"
    assert count_functions("a.py", python) == 3
    assert count_functions("a.go", b"package p\n\nfunc f() { _ = func() {} }\n") == 2
    java = b"class A { A() {} void m() { Runnable r = () -> {}; } }"
    assert count_functions("A.java", java) == 3
    javascript = b"function f() {}\nconst g = () => 1;\nclass C { m() {} }\n"
    assert count_functions("a.js", javascript) == 3
    assert count_functions("a.env", b"X=1\n") == 0
