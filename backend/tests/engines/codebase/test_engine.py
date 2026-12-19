"""Codebase engine skeleton: repository unpacking, inventory, budgets and the finding cap.
All repositories here are synthetic, built in memory."""

import io
import json
import sys
import time
import zipfile

import pytest

from tervon.engines import registry
from tervon.engines.base import AnalysisInput, FindingData, Severity
from tervon.engines.codebase import CodebaseEngine, RepositoryUnreadable, report
from tervon.engines.codebase.budget import Budget
from tervon.engines.codebase.files import FileKind
from tervon.intake.types import InputType
from tervon.workers.isolation import EngineCrashed, run_isolated
from tests.engines.codebase.sources import HELLO

MB = 1_000_000
MODE = "strict" if sys.platform == "linux" else "none"
linux_only = pytest.mark.skipif(
    sys.platform != "linux", reason="strict isolation and RLIMIT_AS are only enforced on Linux"
)


def _zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _item(data: bytes) -> AnalysisInput:
    return AnalysisInput(InputType.REPOSITORY, "repo.zip", data, ())


def _by_rule(findings: tuple[FindingData, ...] | list[FindingData]) -> dict[str, FindingData]:
    return {f.rule_id or "": f for f in findings}


def test_engine_is_registered_for_repositories() -> None:
    engine = registry.get_engine("codebase")
    assert isinstance(engine, CodebaseEngine)
    assert (engine.version, engine.input_types) == ("0.1.0", frozenset({InputType.REPOSITORY}))


def test_engine_reads_zip_and_reports_inventory() -> None:
    repo = {
        "build/app/main.py": HELLO["python"],  # one top folder (named like a vendor dir): stripped
        "build/app/util.py": HELLO["python"],
        "build/web/index.js": HELLO["javascript"],
        "build/web/node_modules/x/index.js": HELLO["javascript"],
        "build/cmd/main.go": HELLO["go"],
        "build/requirements.txt": b"requests==2.0\n",
        "build/logo.png": b"\x89PNG\r\n",
        "build/README.md": b"# synthetic\n",
    }
    findings = CodebaseEngine().analyze(_item(_zip(repo))).findings
    rules = _by_rule(findings)
    assert set(rules) == {"code.inventory"}
    inv = rules["code.inventory"]
    assert inv.severity is Severity.INFO and inv.confidence is None and inv.file_path is None
    assert inv.evidence == (
        "source:python 2, source:javascript 1, source:go 1, manifest 1, binary 1, vendor 1, other 1"
    )
    assert "main" not in inv.evidence and "README" not in inv.evidence  # no names from the input


def test_nothing_analysable_says_so() -> None:
    repo = {"a.png": b"\x89PNG", "b/A.class": b"\xca\xfe\xba\xbe", "c.min.js": b"var a;"}
    rules = _by_rule(CodebaseEngine().analyze(_item(_zip(repo))).findings)
    assert set(rules) == {"code.inventory", "code.nothing_analysed"}
    nothing = rules["code.nothing_analysed"]
    assert nothing.severity is Severity.INFO
    assert "no rule matched" not in (nothing.plain or "").lower()
    assert "safe" not in (nothing.plain or "").lower()


def test_limits_and_skips_are_counted() -> None:
    repo = {"big.py": b"x = 1\n" * 200, "small.py": HELLO["python"], "lib.go": HELLO["go"]}
    rules = _by_rule(CodebaseEngine(max_file_bytes=1000).analyze(_item(_zip(repo))).findings)
    assert rules["code.truncated"].evidence == "Skipped: file_too_large 1"
    assert "code.nothing_analysed" not in rules

    rules = _by_rule(CodebaseEngine(deadline_s=0).analyze(_item(_zip(repo))).findings)
    marker = rules["code.truncated"]
    assert marker.evidence == "Skipped: deadline 3"
    assert marker.severity is Severity.INFO and "big" not in marker.evidence
    assert "code.nothing_analysed" in rules  # nothing was read before the deadline


def test_parse_errors_are_counted_not_treated_as_clean() -> None:
    repo = {"deep.js": b"(" * 10_000 + b")" * 10_000, "bad.py": b"def f(:\n", "ok.go": HELLO["go"]}
    rules = _by_rule(CodebaseEngine().analyze(_item(_zip(repo))).findings)
    assert rules["code.truncated"].evidence == "Skipped: parse_error 2"


def _f(severity: Severity, n: int) -> FindingData:
    return FindingData(
        category="code", severity=severity, evidence=f"e{n}", explanation="x", remediation="r"
    )


def test_over_finding_cap_keeps_most_serious_and_marker() -> None:
    hits = [_f(Severity.LOW, 0), _f(Severity.CRITICAL, 1), _f(Severity.INFO, 2)]
    hits += [_f(Severity.MEDIUM, 3), _f(Severity.HIGH, 4), _f(Severity.HIGH, 5)]
    counts = {FileKind.PYTHON: 1}
    out = report(hits, Budget(60, max_findings=3), counts, analysed=1)
    assert [f.evidence for f in out[:3]] == ["e1", "e4", "e5"]
    rules = _by_rule(out[3:])
    assert set(rules) == {"code.inventory", "code.truncated"}  # added after the cap
    assert rules["code.truncated"].evidence == "Skipped: finding_cap 3"


def test_unsafe_archive_inside_child_fails_closed() -> None:
    evil = _zip({"../escape.py": b"x = 1\n"})
    with pytest.raises(RepositoryUnreadable) as exc:
        CodebaseEngine().analyze(_item(evil))
    assert str(exc.value) == "repository could not be read"
    with pytest.raises(RepositoryUnreadable):
        CodebaseEngine().analyze(_item(b"not a zip"))
    with pytest.raises(EngineCrashed):  # the child never answers with a partial result
        run_isolated("codebase", _item(evil), 30, 512 * MB, MODE)


def test_crlf_bom_invalid_utf8_nul_files_do_not_crash() -> None:
    repo = {
        "bom.py": b"\xef\xbb\xbfx = 1\r\ny = 2\r\n",
        "bad.js": b"var s = '\xff\xfe\xc3';\r\n",
        "nul.go": b"package main\x00\x00\x01",  # named like source, contains binary
        "empty.java": b"",
    }
    rules = _by_rule(CodebaseEngine().analyze(_item(_zip(repo))).findings)
    inventory = "source:python 1, source:javascript 1, binary 1, other 1"
    assert rules["code.inventory"].evidence == inventory
    assert "code.nothing_analysed" not in rules


def test_zip_of_1000_tiny_files_within_budget() -> None:
    repo = {f"src/m{i:04d}.py": HELLO["python"] for i in range(1000)}
    t0 = time.perf_counter()
    rules = _by_rule(CodebaseEngine().analyze(_item(_zip(repo))).findings)
    seconds = time.perf_counter() - t0
    print(f"\n[measured] {sys.platform} in-process, 1000 tiny files: {seconds:.3f} s")
    assert rules["code.inventory"].evidence == "source:python 1000"
    assert set(rules) == {"code.inventory"} and seconds < 10


def _worst_case_repository() -> bytes:
    # 1000 files, just under 50 MB uncompressed: one dense 1 MB single-line JS file plus 999
    # files of about 49 KB of repeated source across all languages.
    unit = b"var a=[1,2,3].map(function(x){return x*2});"
    files = {"repo/web/dense.js": unit * (MB // len(unit))}
    languages = sorted(HELLO)
    ext = {"python": "py", "javascript": "js", "typescript": "ts", "java": "java", "c": "c"}
    ext |= {"cpp": "cpp", "go": "go"}
    for i in range(999):
        language = languages[i % len(languages)]
        body = HELLO[language] * (49_000 // len(HELLO[language]))
        files[f"repo/src/f{i:03d}.{ext[language]}"] = body
    total = sum(len(d) for d in files.values())
    assert len(files) == 1000 and 49 * MB < total <= 50 * MB
    data = _zip(files)
    assert len(data) <= 10 * MB
    return data


@linux_only
def test_worst_case_repository_in_strict_child() -> None:
    data = _worst_case_repository()
    t0 = time.perf_counter()
    result = run_isolated(
        "t_codebase_measured",
        _item(data),
        30,
        512 * MB,
        "strict",
        extra_modules=("tests.engines.codebase.parser_engines",),
    )
    seconds = time.perf_counter() - t0
    stats = json.loads(result.findings[0].evidence)
    print(
        f"\n[measured] {sys.platform} strict 512 MB, worst-case repository (zip {len(data)} B): "
        f"{seconds:.2f} s wall, engine {stats['seconds']:.2f} s, "
        f"peak RSS {stats['rss_peak'] / MB:.1f} MB, findings {stats['findings']}"
    )
    assert seconds < 30 and stats["rss_peak"] < 512 * MB
    assert "source:javascript" in stats["findings"]["code.inventory"]
