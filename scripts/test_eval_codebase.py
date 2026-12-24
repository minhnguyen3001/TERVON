from pathlib import Path

import pytest
from eval_codebase import CORPUS, MARKERS, count_functions, load, main


def test_every_output_line_says_synthetic(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--no-strict"]) == 0  # also checks every rule has at least 3 + 3 snippets
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) > 60 and all(line.startswith("[synthetic] ") for line in lines)


def test_every_corpus_file_is_labelled_and_holds_no_token_prefix() -> None:
    files = [p for p in CORPUS.rglob("*") if p.is_file() and not p.name.startswith(".")]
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


def test_hidden_files_in_the_corpus_are_ignored(tmp_path: Path) -> None:
    rule = tmp_path / "py.eval_exec"
    rule.mkdir()
    (rule / "vulnerable_a.py").write_text("eval(x)\n")
    (rule / "clean_a.py").write_text("print(x)\n")
    (rule / ".DS_Store").write_bytes(b"\x00\x01Bud1\xff")  # the Mac writes these
    (tmp_path / ".DS_Store").write_bytes(b"\x00")
    assert load(tmp_path) == {
        "py.eval_exec": {
            "vulnerable": [("vulnerable_a.py", b"eval(x)\n")],
            "clean": [("clean_a.py", b"print(x)\n")],
        }
    }
