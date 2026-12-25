"""Codebase engine skeleton: repository unpacking, inventory, budgets and the finding cap.
All repositories here are synthetic, built in memory."""

import io
import json
import re
import sys
import time
import zipfile
from dataclasses import replace

import pytest

from tervon.engines import registry
from tervon.engines.base import AnalysisInput, FindingData, MemberSelection, Severity
from tervon.engines.codebase import CodebaseEngine, RepositoryUnreadable, report
from tervon.engines.codebase.budget import Budget
from tervon.engines.codebase.files import FileKind
from tervon.engines.codebase.manifests import MAX_PACKAGE_REPLY_BYTES
from tervon.intake.indicators import Indicator, IndicatorKind
from tervon.intake.types import InputType
from tervon.workers.isolation import EngineCrashed, _member_selection, run_isolated
from tests.engines.codebase.sources import HELLO

MB = 1_000_000
HELPERS = ("tests.engines.codebase.parser_engines",)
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
    assert set(rules) == {"code.inventory", "code.dependencies", "code.truncated"}
    assert rules["code.truncated"].evidence == "Skipped: vendor 1"
    inv = rules["code.inventory"]
    assert inv.severity is Severity.INFO and inv.confidence is None and inv.file_path is None
    assert inv.evidence == (
        "source:python 2, source:javascript 1, source:go 1, manifest 1, binary 1, vendor 1, other 1"
    )
    assert "main" not in inv.evidence and "README" not in inv.evidence  # no names from the input


def test_nothing_analysable_says_so() -> None:
    repo = {"a.png": b"\x89PNG", "b/A.class": b"\xca\xfe\xba\xbe", "c.min.js": b"var a;"}
    rules = _by_rule(CodebaseEngine().analyze(_item(_zip(repo))).findings)
    assert set(rules) == {"code.inventory", "code.nothing_analysed", "code.truncated"}
    assert rules["code.truncated"].evidence == "Skipped: minified 1"
    nothing = rules["code.nothing_analysed"]
    assert nothing.severity is Severity.INFO
    assert "no rule matched" not in (nothing.plain or "").lower()
    assert "safe" not in (nothing.plain or "").lower()


def test_manifest_only_repository_is_not_analysed() -> None:
    # Manifests give package indicators, but no source file was analysed.
    result = CodebaseEngine().analyze(_item(_zip({"requirements.txt": b"a==1\n"})))
    rules = _by_rule(result.findings)
    assert set(rules) == {"code.inventory", "code.dependencies", "code.nothing_analysed"}
    assert rules["code.inventory"].evidence == "manifest 1"
    assert result.indicators == (Indicator(IndicatorKind.PACKAGE, "PyPI:a@1"),)


def test_manifests_with_a_utf8_bom_are_read_whole() -> None:
    bom = b"\xef\xbb\xbf"
    files = {
        "requirements.txt": bom + b"requests==2.31.0\nflask==3.0\n",  # first line kept
        "web/package.json": bom + b'{"dependencies": {"express": "4.18.2"}}',  # not an error
    }
    result = CodebaseEngine().analyze(_item(_zip(files)))
    assert result.indicators == tuple(
        Indicator(IndicatorKind.PACKAGE, v)
        for v in ("PyPI:requests@2.31.0", "PyPI:flask@3.0", "npm:express@4.18.2")
    )
    assert "code.truncated" not in _by_rule(result.findings)  # no manifest_error


_MANIFESTS = {
    "repo/requirements.txt": b"requests==2.31.0\nflask>=3\n",
    "repo/web/package.json": b'{"dependencies": {"express": "^4.18.2"}, '
    b'"devDependencies": {"jest": "29.0.0"}}',
    "repo/cmd/go.mod": b"module m\nrequire golang.org/x/text v0.14.0\n",
    "repo/java/pom.xml": b"<project><dependencies><dependency><groupId>junit</groupId>"
    b"<artifactId>junit</artifactId><version>4.13.2</version></dependency></dependencies>"
    b"</project>",
    "repo/vendor/requirements.txt": b"hidden==1\n",  # vendored: not read
    "repo/requirements-dev.txt": b"pytest==8\n",  # not a manifest name
}


def test_dependency_manifests_give_package_indicators_and_a_counts_summary() -> None:
    result = CodebaseEngine().analyze(_item(_zip(_MANIFESTS)))
    assert result.indicators == tuple(
        Indicator(IndicatorKind.PACKAGE, v)
        for v in (
            "Go:golang.org/x/text@v0.14.0",
            "Maven:junit:junit@4.13.2",
            "PyPI:requests@2.31.0",
            "npm:express@^4.18.2",
            "npm:jest@29.0.0",
        )
    )
    deps = _by_rule(result.findings)["code.dependencies"]
    assert deps.severity is Severity.INFO and deps.file_path is None and deps.cwe is None
    assert deps.evidence == "Manifests read 4; packages listed: Go 1, Maven 1, PyPI 1, npm 2"
    for name in ("requests", "express", "junit", "golang", "jest"):
        assert name not in deps.evidence  # counts only, never names from the input


def test_package_cap_counts_entries_past_it_and_ignores_duplicates() -> None:
    repo = {
        "a/requirements.txt": b"".join(b"p%d==1\n" % i for i in range(3000)),
        "b/requirements.txt": b"".join(b"p%d==1\n" % i for i in range(3000)),  # duplicates
        "package.json": json.dumps(
            {"dependencies": {f"n{i}": "1" for i in range(3000)}}, indent=0
        ).encode(),
    }
    result = CodebaseEngine().analyze(_item(_zip(repo)))
    assert len(result.indicators) == 5000
    rules = _by_rule(result.findings)
    assert rules["code.truncated"].evidence == "Skipped: package_cap 1000"
    assert rules["code.dependencies"].evidence == (
        "Manifests read 3; packages listed: PyPI 3000, npm 2000"
    )


def test_unreadable_and_oversize_manifests_are_counted() -> None:
    laughs = b'<?xml version="1.0"?><!DOCTYPE l [<!ENTITY l "lol">]><project>&l;</project>'
    repo = {
        "a/package.json": b"{broken",
        "b/pom.xml": laughs,
        "c/package.json": b"[" * 200_000 + b"]" * 200_000,
        "d/pom.xml": b"<project>" + b" " * 1_000_000 + b"</project>",
        "e/go.mod": b"require x.invalid/ok v1.0.0\n",
    }
    result = CodebaseEngine().analyze(_item(_zip(repo)))
    rules = _by_rule(result.findings)
    # The oversize pom is also past the 1 MB per-file limit for the secret scan (file_too_large);
    # the deep JSON is one long line (long_line).
    assert rules["code.truncated"].evidence == (
        "Skipped: file_too_large 1, long_line 1, manifest_error 3, manifest_too_large 1"
    )
    assert rules["code.dependencies"].evidence == "Manifests read 1; packages listed: Go 1"
    assert result.indicators == (Indicator(IndicatorKind.PACKAGE, "Go:x.invalid/ok@v1.0.0"),)


def test_long_non_ascii_package_names_fit_the_child_reply() -> None:
    # The child's reply is JSON with ensure_ascii, so each CJK character costs 6 bytes: 1,500
    # names of 2,000 characters (12 KB each) would be an 18 MB reply, past the 16 MB the parent
    # reads, and the whole analysis would fail. The engine stops listing at the payload limit.
    name = "\u4e2d" * 1990
    repo = {
        f"m{f}/package.json": json.dumps(
            {"dependencies": {f"{name}{f}-{i:03d}": "1" for i in range(150)}},
            indent=0,
            ensure_ascii=False,
        ).encode()
        for f in range(10)
    }
    repo["keys.py"] = b'key = "AK' + b'IASYNTHETICTEST000"\n'
    assert all(len(d) <= MB for d in repo.values())
    result = run_isolated("codebase", _item(_zip(repo)), 30, 512 * MB, MODE)
    rules = _by_rule(result.findings)
    assert "secret.aws_access_key" in rules  # the rest of the analysis survives
    listed = len(result.indicators)
    assert 0 < listed < 1500
    assert rules["code.truncated"].evidence == f"Skipped: package_bytes {1500 - listed}"
    assert (
        rules["code.dependencies"].evidence == f"Manifests read 10; packages listed: npm {listed}"
    )
    reply = sum(len(json.dumps(i.value)) for i in result.indicators)
    assert reply <= MAX_PACKAGE_REPLY_BYTES


def test_manifests_without_packages_still_say_so() -> None:
    result = CodebaseEngine().analyze(_item(_zip({"requirements.txt": b"flask\n"})))
    assert _by_rule(result.findings)["code.dependencies"].evidence == (
        "Manifests read 1; packages listed: 0"
    )
    assert result.indicators == ()


def test_top_folder_is_stripped_only_when_it_is_the_only_one() -> None:
    two_tops = {"build/gen.py": HELLO["python"], "src/app.py": HELLO["python"]}
    rules = _by_rule(CodebaseEngine().analyze(_item(_zip(two_tops))).findings)
    assert rules["code.inventory"].evidence == "source:python 1, vendor 1"
    for single in ({"only.py": HELLO["python"]}, {"repo/only.py": HELLO["python"]}):
        rules = _by_rule(CodebaseEngine().analyze(_item(_zip(single))).findings)
        assert set(rules) == {"code.inventory"}
        assert rules["code.inventory"].evidence == "source:python 1"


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
    assert rules["code.truncated"].evidence == "Skipped: long_line 1, parse_error 2"  # deep.js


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
    assert set(rules) == {"code.inventory"}  # no skips: BOM, CRLF and bad UTF-8 parse cleanly


def _hostile(unit: bytes, size: int) -> bytes:
    """Synthetic input that makes tree-sitter blow up in time or memory (measured: 1 MB of `a<`
    is about 5 s and 2.8 GB in C++, 100 KB is about 27 s and 13 GB in Java)."""
    return unit * (size // len(unit))


HOSTILE = {
    "x.cpp": _hostile(b"a<", MB - 1),
    "x.ts": _hostile(b"a<", MB - 1),
    "X.java": _hostile(b"a<", 100_000),
    "y.ts": _hostile(b"a<b,", 100_000),
    "z.py": _hostile(b"[,a", 100_000),
    "w.js": _hostile(b"-;", 100_000),
    "v.py": _hostile(b",-", 100_000),
    # Found by a fuzz run: the cost depends on where the input ends (20,000 % 3 == 2 ends on
    # `a[`), so the prefix samples must end like the real file.
    "u.c": _hostile(b"a[<", 20_000),
    "t.go": _hostile(b"a[,", 20_000),
    "Y.java": _hostile(b"a<", 20_000) + b"a",  # ends on `a`: cheap samples if cut on `<`
}


def test_hostile_sources_are_skipped_and_counted_rest_analysed() -> None:
    repo = {**HOSTILE, "ok.go": HELLO["go"]}
    t0 = time.perf_counter()
    rules = _by_rule(CodebaseEngine().analyze(_item(_zip(repo))).findings)
    seconds = time.perf_counter() - t0
    print(f"\n[measured] {sys.platform} in-process, {len(HOSTILE)} hostile files: {seconds:.2f} s")
    n = len(HOSTILE)  # each is one line past MAX_LINE, so also counted as long_line
    assert rules["code.truncated"].evidence == f"Skipped: long_line {n}, parse_limit {n}"
    assert "code.nothing_analysed" not in rules  # ok.go was analysed
    assert seconds < 10


@linux_only
def test_hostile_sources_in_strict_child() -> None:
    repo = {**HOSTILE, "ok.go": HELLO["go"]}
    result = run_isolated(
        "t_codebase_measured", _item(_zip(repo)), 30, 512 * MB, "strict", extra_modules=HELPERS
    )
    stats = json.loads(result.findings[0].evidence)
    print(
        f"\n[measured] {sys.platform} strict 512 MB, {len(HOSTILE)} hostile files: "
        f"engine {stats['seconds']:.2f} s, peak RSS {stats['rss_peak'] / MB:.1f} MB"
    )
    n = len(HOSTILE)
    assert stats["findings"]["code.truncated"] == f"Skipped: long_line {n}, parse_limit {n}"
    assert "code.nothing_analysed" not in stats["findings"]


def test_zip_of_1000_tiny_files_within_budget() -> None:
    repo = {f"src/m{i:04d}.py": HELLO["python"] for i in range(1000)}
    t0 = time.perf_counter()
    rules = _by_rule(CodebaseEngine().analyze(_item(_zip(repo))).findings)
    seconds = time.perf_counter() - t0
    print(f"\n[measured] {sys.platform} in-process, 1000 tiny files: {seconds:.3f} s")
    assert rules["code.inventory"].evidence == "source:python 1000"
    assert set(rules) == {"code.inventory"} and seconds < 10


def _worst_case_repository() -> bytes:
    # 1000 files, just under 50 MB uncompressed: one dense 1 MB single-line JS file, one hostile
    # Java file and 998 files of about 49 KB of repeated source across all languages.
    unit = b"var a=[1,2,3].map(function(x){return x*2});"
    files = {"repo/web/dense.js": unit * (MB // len(unit))}
    ext = {"python": "py", "javascript": "js", "typescript": "ts", "java": "java", "c": "c"}
    ext |= {"cpp": "cpp", "go": "go", "php": "php", "ruby": "rb", "rust": "rs"}
    languages = sorted(ext)
    files["repo/src/hostile.java"] = HOSTILE["X.java"]
    for i in range(998):
        language = languages[i % len(languages)]
        body = HELLO[language] * (49_000 // len(HELLO[language]))
        if language == "php":  # one <?php tag, then statements on lines (a second tag is an error)
            body = b"<?php\n" + b'echo "hi";\n' * (49_000 // 11)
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
        extra_modules=HELPERS,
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
    # The dense 1 MB file is parsed in full; only the hostile file is skipped. Both are single
    # lines past MAX_LINE, scanned for secrets up to there. parse_limit and deadline are
    # wall-clock based: on a slow or loaded machine more files may be skipped, never fewer.
    truncated = stats["findings"]["code.truncated"]
    if "deadline" not in truncated:
        assert re.fullmatch(r"Skipped: long_line 2, parse_limit [1-9]\d*", truncated)
    else:
        assert re.fullmatch(
            r"Skipped: deadline \d+(, long_line [12])?(, parse_limit \d+)?", truncated
        )


_PY_UNIT = b"""import os, subprocess, yaml, hashlib, tempfile, pickle, requests, ssl, random, jwt
from Crypto.Cipher import AES
def handler(request, cur, app, url, resp, key, iv):
    os.system("ls -l")
    eval("1 + 1")
    subprocess.run("ls", shell=True)
    data = yaml.load(request.body, Loader=yaml.SafeLoader)
    obj = pickle.loads(b"N.")
    cur.execute("SELECT * FROM t WHERE id = %s", (request.id,))
    digest = hashlib.sha256(data).hexdigest()
    requests.get(url, verify=True)
    app.run(debug=False)
    fd, name = tempfile.mkstemp()
    app.run(host="127.0.0.1")  # not "::" or 0.0.0.0
    CORS(app, origins=ORIGINS, supports_credentials=True)
    resp.headers["Access-Control-Allow-Origin"] = ORIGIN
    ctx = ssl.create_default_context()  # no PROTOCOL_ or _METHOD constants
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    box = AES.new(key, AES.MODE_GCM, nonce=iv)
    resp.set_cookie("sid", name, secure=True, httponly=True)  # SECURE, HTTPONLY
    claims = jwt.decode(request.token, key, ["HS256"], options={"verify_signature": True})
    n = random.random()
    etag = hashlib.md5(data, usedforsecurity=False).hexdigest()  # not sha1 or tempfile.mktemp
    return {"ok": True, "items": [x.strip() for x in name.split(",")], "o": obj, "d": digest}
"""


def test_python_heavy_unit_is_safe_shaped() -> None:
    from tervon.engines.codebase.lang_python import RULES as PY_RULES
    from tervon.engines.codebase.lang_python import scan as scan_py
    from tervon.engines.codebase.parsers import parse

    tree = parse("python", _PY_UNIT)
    assert not tree.root_node.has_error
    assert scan_py(tree, _PY_UNIT, Budget(60)) == []
    assert all(any(w.encode() in _PY_UNIT for w in rule.words) for rule in PY_RULES if rule.words)


def _python_heavy_repository() -> bytes:
    # 1000 Python files of about 49 KB, each naming every rule's trigger words (so no rule is
    # skipped by its word filter) in safe-shaped calls, plus one os.system(cmd) line.
    body = _PY_UNIT * (49_000 // len(_PY_UNIT)) + b"os.system(cmd)\n"
    files = {f"repo/src/m{i:03d}.py": body for i in range(1000)}
    assert 45 * MB < sum(len(d) for d in files.values()) <= 50 * MB
    return _zip(files)


@linux_only
def test_python_heavy_repository_in_strict_child() -> None:
    data = _python_heavy_repository()
    t0 = time.perf_counter()
    result = run_isolated(
        "t_codebase_measured", _item(data), 30, 512 * MB, "strict", extra_modules=HELPERS
    )
    seconds = time.perf_counter() - t0
    stats = json.loads(result.findings[0].evidence)
    truncated = stats["findings"].get("code.truncated", "")
    print(
        f"\n[measured] {sys.platform} strict 512 MB, Python-heavy repository: "
        f"{seconds:.2f} s wall, engine {stats['seconds']:.2f} s, "
        f"peak RSS {stats['rss_peak'] / MB:.1f} MB, truncated: {truncated}"
    )
    assert seconds < 30 and stats["rss_peak"] < 512 * MB
    assert "py.os_system" in stats["findings"]  # the one vulnerable line of the files read
    # 1000 hits, 300 listed: finding_cap 700. On a slow or loaded machine the deadline may cut
    # files (counted), so fewer hits and a smaller cap (or none).
    if "deadline" not in truncated:
        assert truncated == "Skipped: finding_cap 700"
    else:
        assert re.fullmatch(r"Skipped: deadline \d+(, finding_cap \d+)?", truncated)


def _address_lines(n: int = 68) -> bytes:
    """`n` lines of string literals that the network rules read (plain http, ftp, telnet and
    private IP addresses on hosts that are not local)."""
    forms = (
        b'BASE_%d = "http://api.acme-corp.io/v1/items"\n',
        b'MIRROR_%d = "ftp://files.acme-corp.io/pub"\n',
        b'HOST_%d = "10.0.0.5:8080"\n',
        b'PANEL_%d = "telnet://192.168.1.20"\n',
    )
    return b"".join(forms[i % len(forms)] % i for i in range(n))


@linux_only
def test_literal_heavy_python_repository_in_strict_child() -> None:
    # The Python-heavy files with 68 address lines each: both the pattern rules and the
    # string-literal rules read every file (the engine's slowest synthetic case).
    head = _address_lines()
    units = _PY_UNIT * ((49_000 - len(head)) // len(_PY_UNIT))
    files = {f"repo/src/m{i:03d}.py": head + units + b"os.system(cmd)\n" for i in range(1000)}
    assert 45 * MB < sum(len(d) for d in files.values()) <= 50 * MB
    t0 = time.perf_counter()
    result = run_isolated(
        "t_codebase_measured", _item(_zip(files)), 30, 512 * MB, "strict", extra_modules=HELPERS
    )
    seconds = time.perf_counter() - t0
    stats = json.loads(result.findings[0].evidence)
    truncated = stats["findings"].get("code.truncated", "")
    print(
        f"\n[measured] {sys.platform} strict 512 MB, literal-heavy Python repository: "
        f"{seconds:.2f} s wall, engine {stats['seconds']:.2f} s, "
        f"peak RSS {stats['rss_peak'] / MB:.1f} MB, truncated: {truncated}"
    )
    assert seconds < 30 and stats["rss_peak"] < 512 * MB
    # The 300 kept findings are the HIGH os.system ones; the address hits are counted.
    assert "py.os_system" in stats["findings"]
    # Many hits per file: past 300 listed and 20 per rule per file, counted. On a slow or
    # loaded machine the deadline may cut files (counted).
    assert re.fullmatch(r"Skipped: (deadline \d+, )?finding_cap \d+, rule_cap \d+", truncated)


_JS_UNIT = b"""const cp = require('child_process');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
function handler(req, res, db, el, document, app, allowed) {
  const v = eval('1 + 1') + new Function('return 1')();
  setTimeout(() => cp.exec('ls -l'), 10);
  el.innerHTML = '<b>ok</b>';
  document.write('<p>hi</p>');
  const props = { dangerouslySetInnerHTML: { __html: '<i>x</i>' } };
  db.query('SELECT * FROM t WHERE id = $1', [req.id]);
  const opts = { rejectUnauthorized: true, agent: process.env.NODE_TLS_REJECT_UNAUTHORIZED };
  const n = Math.random() * crypto.createHash('sha256').update(String(v)).digest().length;
  const claims = jwt.verify(req.token, req.key, { algorithms: ['HS256'], none: false });
  app.listen(3000, '127.0.0.1'); // not '::' or 0.0.0.0
  app.use(cors({ origin: allowed, credentials: true }));
  res.setHeader('Access-Control-Allow-Origin', allowed);
  const tlsOpts = { minVersion: 'TLSv1.2', secureProtocol: 'TLS_method' };
  const box = crypto.createCipheriv('aes-256-gcm', req.key, req.iv);
  app.use(session({ cookie: { secure: true, httpOnly: true } }));
  return res.json({ v, n, props, opts, claims, tlsOpts, box, d: jwt.decode });
}
"""


def _js_heavy_repository() -> bytes:
    # 1000 JavaScript and TypeScript files of about 49 KB, each naming every rule's trigger
    # words (so no rule is skipped by its word filter) in safe-shaped code, plus one eval(cmd).
    body = _JS_UNIT * (49_000 // len(_JS_UNIT)) + b"eval(cmd);\n"
    files = {f"repo/src/m{i:03d}.{('js', 'ts')[i % 2]}": body for i in range(1000)}
    assert 45 * MB < sum(len(d) for d in files.values()) <= 50 * MB
    return _zip(files)


def test_js_heavy_unit_is_safe_shaped() -> None:
    from tervon.engines.codebase.lang_javascript import RULES as JS_RULES
    from tervon.engines.codebase.lang_javascript import scan as scan_js
    from tervon.engines.codebase.parsers import parse

    for language in ("javascript", "typescript"):
        tree = parse(language, _JS_UNIT)
        assert not tree.root_node.has_error
        assert scan_js(language, tree, _JS_UNIT, Budget(60)) == []
    assert all(any(w.encode() in _JS_UNIT for w in rule.words) for rule in JS_RULES)


@linux_only
def test_js_heavy_repository_in_strict_child() -> None:
    data = _js_heavy_repository()
    t0 = time.perf_counter()
    result = run_isolated(
        "t_codebase_measured", _item(data), 30, 512 * MB, "strict", extra_modules=HELPERS
    )
    seconds = time.perf_counter() - t0
    stats = json.loads(result.findings[0].evidence)
    truncated = stats["findings"].get("code.truncated", "")
    print(
        f"\n[measured] {sys.platform} strict 512 MB, JS/TS-heavy repository: "
        f"{seconds:.2f} s wall, engine {stats['seconds']:.2f} s, "
        f"peak RSS {stats['rss_peak'] / MB:.1f} MB, truncated: {truncated}"
    )
    assert seconds < 30 and stats["rss_peak"] < 512 * MB
    assert "js.eval" in stats["findings"]  # the one vulnerable line of the files read
    # 1000 hits, 300 listed: finding_cap 700. On a slow or loaded machine the deadline may cut
    # files (counted), so fewer hits and a smaller cap (or none).
    if "deadline" not in truncated:
        assert truncated == "Skipped: finding_cap 700"
    else:
        assert re.fullmatch(r"Skipped: deadline \d+(, finding_cap \d+)?", truncated)


@linux_only
def test_js_match_heavy_files_in_strict_child() -> None:
    # Files of about 1 MB that make many query matches each (matches are held in a list).
    n = 990_000
    repo = {
        "eval.js": b"eval(x);\n" * (n // 9),
        "args.js": b"new Function(" + b"a," * (n // 2) + b"a);\n",
        "none.js": b"x = {algorithms: [" + b"'none'," * (n // 7) + b"'none']};\n",
        "deep.js": b"x = " + b"[" * 2000 + b"Math.random()," * (n // 15) + b"]" * 2000 + b";\n",
        # Each names file holds a trigger word, so the import resolver runs on it: one pattern
        # per name made it quadratic (40 KB with 20,000 names took 17 s).
        "names.js": b"// eval\nconst {" + b"a," * (n // 2) + b"a} = require('m');\n",
        "pairs.js": b"// eval\nconst {" + b"a:b," * (n // 4) + b"a:b} = require('m');\n",
        "imports.js": b"// eval\nimport {" + b"a," * (n // 2) + b"a} from 'm';\n",
    }
    result = run_isolated(
        "t_codebase_measured", _item(_zip(repo)), 30, 512 * MB, "strict", extra_modules=HELPERS
    )
    stats = json.loads(result.findings[0].evidence)
    truncated = stats["findings"].get("code.truncated", "")
    print(
        f"\n[measured] {sys.platform} strict 512 MB, JS match-heavy files: "
        f"engine {stats['seconds']:.2f} s, peak RSS {stats['rss_peak'] / MB:.1f} MB, {truncated}"
    )
    assert stats["rss_peak"] < 512 * MB and stats["seconds"] < 15
    assert "js.eval" in stats["findings"] and "rule_cap" in truncated
    assert "deadline" not in truncated and "import_cap" in truncated


_JAVA_UNIT = b"""// No ObjectInputStream here: any one is reported (no safe-shaped form).
@CrossOrigin(origins = ORIGIN)
class Handler implements X509TrustManager, HostnameVerifier {
  private static final Runtime RT = Runtime.getRuntime();
  public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {
    inner.checkServerTrusted(c, a);
  }
  public boolean verify(String host, SSLSession s) { return host.equals("a.example"); }
  Object handle(Connection conn, InputStream in, String id) throws Exception {
    RT.exec(new String[] {"ls", "-l"});
    PreparedStatement p = conn.prepareStatement("SELECT * FROM t WHERE id = ?");
    p.setString(1, id);
    conn.createStatement().executeQuery("SELECT 1");
    DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
    f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    XMLInputFactory x = XMLInputFactory.newFactory();
    x.setProperty(XMLInputFactory.SUPPORT_DTD, false);
    byte[] d = MessageDigest.getInstance("SHA-256").digest(id.getBytes());
    Cipher k = Cipher.getInstance("AES/GCM/NoPadding");
    HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> h.endsWith(".example"));
    int n = new SecureRandom().nextInt() + new ObjectOutputStream(out).hashCode();
    server.bind(new InetSocketAddress("127.0.0.1", 8080)); // not "::" or 0.0.0.0
    registry.addMapping("/api").allowedOrigins(ORIGIN).allowCredentials(true);
    SSLContext t = SSLContext.getInstance("TLSv1.3");
    socket.setEnabledProtocols(new String[] {"TLSv1.3"});
    cookie.setSecure(true);
    cookie.setHttpOnly(true);
    Object cl = Jwts.parser().verifyWith(k).build().parseSignedClaims(id); // not Algorithm none
    return new DataInputStream(in).readUTF() + d.length + k + n;
  }
}
"""


def _java_heavy_repository() -> bytes:
    # 1000 Java files of about 49 KB, each naming every rule's trigger words (so no rule is
    # skipped by its word filter) in safe-shaped code, plus one MD5 call.
    tail = b'class Weak { Object m() { return MessageDigest.getInstance("MD5"); } }\n'
    body = _JAVA_UNIT * (49_000 // len(_JAVA_UNIT)) + tail
    files = {f"repo/src/M{i:03d}.java": body for i in range(1000)}
    assert 45 * MB < sum(len(d) for d in files.values()) <= 50 * MB
    return _zip(files)


def test_java_heavy_unit_is_safe_shaped() -> None:
    from tervon.engines.codebase.lang_java import RULES as JAVA_RULES
    from tervon.engines.codebase.lang_java import scan as scan_java
    from tervon.engines.codebase.parsers import parse

    tree = parse("java", _JAVA_UNIT)
    assert not tree.root_node.has_error
    assert scan_java(tree, _JAVA_UNIT, Budget(60)) == []
    assert all(any(w.encode() in _JAVA_UNIT for w in rule.words) for rule in JAVA_RULES)


@linux_only
def test_java_heavy_repository_in_strict_child() -> None:
    data = _java_heavy_repository()
    t0 = time.perf_counter()
    result = run_isolated(
        "t_codebase_measured", _item(data), 30, 512 * MB, "strict", extra_modules=HELPERS
    )
    seconds = time.perf_counter() - t0
    stats = json.loads(result.findings[0].evidence)
    truncated = stats["findings"].get("code.truncated", "")
    print(
        f"\n[measured] {sys.platform} strict 512 MB, Java-heavy repository: "
        f"{seconds:.2f} s wall, engine {stats['seconds']:.2f} s, "
        f"peak RSS {stats['rss_peak'] / MB:.1f} MB, truncated: {truncated}"
    )
    assert seconds < 30 and stats["rss_peak"] < 512 * MB
    assert "java.weak_hash" in stats["findings"]  # the one vulnerable line of the files read
    # 1000 hits, 300 listed: finding_cap 700. On a slow or loaded machine the deadline may cut
    # files (counted), so fewer hits and a smaller cap (or none).
    if "deadline" not in truncated:
        assert truncated == "Skipped: finding_cap 700"
    else:
        assert re.fullmatch(r"Skipped: deadline \d+(, finding_cap \d+)?", truncated)


def _in_method(body: bytes) -> bytes:
    return b"class A { void m() {\n" + body + b"\n} }\n"


@linux_only
def test_java_match_heavy_files_in_strict_child() -> None:
    # Files of about 1 MB that make many query matches, or deep trees, for the Java rules.
    n = 990_000
    method = b"void m() { DocumentBuilderFactory.newInstance(); }\n"
    trust = b"public void checkServerTrusted(X509Certificate[] c, String a) {}\n"
    nest = b"new Object() { void m() { "
    repo = {
        "Random.java": _in_method(b"new Random();\n" * (n // 14)),
        "Exec.java": _in_method(b"Runtime r;\n" + b"r.exec(c);\n" * (n // 11)),
        "Concat.java": _in_method(b'stmt.executeQuery("a" + ' + b'c + "b" + ' * (n // 11) + b"c);"),
        "Args.java": _in_method(b"Runtime.getRuntime().exec(" + b"c," * (n // 2) + b"c);"),
        "Xxe.java": b"class A {\n" + method * (n // len(method)) + b"}\n",
        "Trust.java": b"class T {\n" + trust * (n // len(trust)) + b"}\n",
        "Deep.java": b"class A { void z() {\n"
        + nest * 1_100
        + b"DocumentBuilderFactory.newInstance(); new Random();"
        + b" } };" * 1_100
        + b" } }\n",
        # 150,000 levels: past the query depth cap, counted as too_deep (took 15.8 s before)
        "Nest.java": b"class A { void z() {\nnew Random();\n"
        + nest * 30_000
        + b" } };" * 30_000
        + b" } }\n",
        "Verifiers.java": _in_method(
            b"HostnameVerifier v = (h, s) -> true" + b", w = (h, s) -> true" * (n // 20) + b";"
        ),
    }
    result = run_isolated(
        "t_codebase_measured", _item(_zip(repo)), 30, 512 * MB, "strict", extra_modules=HELPERS
    )
    stats = json.loads(result.findings[0].evidence)
    truncated = stats["findings"].get("code.truncated", "")
    print(
        f"\n[measured] {sys.platform} strict 512 MB, Java match-heavy files: "
        f"engine {stats['seconds']:.2f} s, peak RSS {stats['rss_peak'] / MB:.1f} MB, {truncated}"
    )
    assert stats["rss_peak"] < 512 * MB and stats["seconds"] < 18
    for rule_id in ("java.insecure_random", "java.runtime_exec", "java.sql_concat"):
        assert rule_id in stats["findings"], rule_id
    for rule_id in ("java.xxe_default_factory", "java.trust_all_certs"):
        assert rule_id in stats["findings"], rule_id
    assert "rule_cap" in truncated and "too_deep" in truncated and "deadline" not in truncated


@linux_only
def test_java_nested_hardened_scopes_in_strict_child() -> None:
    # Three 990 KB files of 1,000 nested factory scopes that overlap, each holding an 850 KB
    # filler before its one hardening line. With every scope searched on its own they used the
    # whole deadline (20.01 s) and the file after them was never read.
    from tests.engines.codebase.test_java_rules import _nested_factories

    hostile = _nested_factories("a" * 850_000).encode()
    repo = {f"A{i}.java": hostile for i in range(3)}
    repo["Z.java"] = b"class Z { void m() {\nint n = new Random().nextInt();\n} }\n"
    result = run_isolated(
        "t_codebase_measured", _item(_zip(repo)), 30, 512 * MB, "strict", extra_modules=HELPERS
    )
    stats = json.loads(result.findings[0].evidence)
    truncated = stats["findings"].get("code.truncated", "")
    print(
        f"\n[measured] {sys.platform} strict 512 MB, nested hardened Java scopes: "
        f"engine {stats['seconds']:.2f} s, peak RSS {stats['rss_peak'] / MB:.1f} MB, {truncated}"
    )
    assert "java.insecure_random" in stats["findings"] and "deadline" not in truncated
    assert "java.xxe_default_factory" not in stats["findings"] and stats["seconds"] < 10


_C_UNIT = b"""#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
/* Safe-shaped calls that name every rule's trigger word: fgets (gets), bounded_strcpy,
   bounded_strcat, my_stpcpy and my_wcscpy, snprintf (sprintf) and vsnprintf (vsprintf),
   tmpnam_checked, tempnam_checked and xmktemp are other functions. */
int handle(const char *in, FILE *f, char *out, size_t n, va_list ap) {
  char buf[64], word[32];
  int k = 0;
  if (fgets(buf, sizeof buf, stdin) == NULL) return -1;
  bounded_strcpy(out, in, n); bounded_strcat(out, in, n);
  my_stpcpy(out, in); my_wcscpy(out, in);
  snprintf(out, n, "%s-%d", in, k);
  vsnprintf(out, n, "%s", ap);
  k += scanf("%31s", word) + fscanf(f, "%d %31s", &k, word) + sscanf(in, "%63[^\\n]", buf);
  k += system("ls -l") + (popen("ls" " -l", "r") != NULL);
  printf("%s\\n", out); fprintf(f, "%d\\n", k); syslog(LOG_INFO, "%s", out);
  tmpnam_checked(out); tempnam_checked(out); xmktemp(out);
  /* Not INADDR_ANY or in6addr_any, not SSLv2_, SSLv3_ or TLSv1_ methods, not EVP_des, EVP_rc4,
     EVP_bf, EVP_cast5, EVP_idea, EVP_seed, _ecb, DES_, RC4 or BF_ ciphers, not MD4, MD4_Init,
     MD5, MD5_Init, SHA1, SHA1_Init, EVP_md4, EVP_md5 or EVP_sha1, not SSL_VERIFY_NONE. */
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
  EVP_EncryptInit_ex(e, EVP_aes_256_gcm(), NULL, key, iv);
  EVP_DigestInit_ex(m, EVP_sha256(), NULL);
  curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 1L); curl_easy_setopt(h, CURLOPT_SSL_VERIFYHOST, 2L);
  return k;
}
"""


def _c_heavy_repository() -> bytes:
    # 1000 C and C++ files of about 49 KB, each naming every rule's trigger words (so no rule
    # is skipped by its word filter) in safe-shaped calls, plus one gets call.
    body = _C_UNIT * (49_000 // len(_C_UNIT)) + b"void w(char *b) { gets(b); }\n"
    files = {f"repo/src/m{i:03d}.{('c', 'cpp')[i % 2]}": body for i in range(1000)}
    assert 45 * MB < sum(len(d) for d in files.values()) <= 50 * MB
    return _zip(files)


def test_c_heavy_unit_is_safe_shaped() -> None:
    from tervon.engines.codebase.lang_c import RULES as C_RULES
    from tervon.engines.codebase.lang_c import scan as scan_c
    from tervon.engines.codebase.parsers import parse

    for language in ("c", "cpp"):
        tree = parse(language, _C_UNIT)
        assert not tree.root_node.has_error
        assert scan_c(language, tree, _C_UNIT, Budget(60)) == []
    assert all(w.encode() in _C_UNIT for rule in C_RULES for w in rule.words)


@linux_only
def test_c_heavy_repository_in_strict_child() -> None:
    data = _c_heavy_repository()
    t0 = time.perf_counter()
    result = run_isolated(
        "t_codebase_measured", _item(data), 30, 512 * MB, "strict", extra_modules=HELPERS
    )
    seconds = time.perf_counter() - t0
    stats = json.loads(result.findings[0].evidence)
    truncated = stats["findings"].get("code.truncated", "")
    print(
        f"\n[measured] {sys.platform} strict 512 MB, C/C++-heavy repository: "
        f"{seconds:.2f} s wall, engine {stats['seconds']:.2f} s, "
        f"peak RSS {stats['rss_peak'] / MB:.1f} MB, truncated: {truncated}"
    )
    assert seconds < 30 and stats["rss_peak"] < 512 * MB
    assert "c.gets" in stats["findings"]  # the one vulnerable line of the files read
    # 1000 hits, 300 listed: finding_cap 700. On a slow or loaded machine the deadline may cut
    # files (counted), so fewer hits and a smaller cap (or none).
    if "deadline" not in truncated:
        assert truncated == "Skipped: finding_cap 700"
    else:
        assert re.fullmatch(r"Skipped: deadline \d+(, finding_cap \d+)?", truncated)


@linux_only
def test_c_match_heavy_files_in_strict_child() -> None:
    # Files of about 1 MB that make many query matches, long argument lists or deep trees for
    # the C and C++ rules, each holding the rule's trigger word.
    n = 990_000
    fn = b"void m(char *c, FILE *f, char *b) {\n"
    repo = {}
    for ext in ("c", "cpp"):
        repo |= {
            f"gets.{ext}": fn + b"gets(b);\n" * (n // 9) + b"}\n",
            f"comments.{ext}": fn + b"fprintf(f, " + b"/**/ " * (n // 5) + b"c);\n}\n",
            f"args.{ext}": fn + b"system(c, " + b"a, " * (n // 3) + b"a);\n}\n",
            f"format.{ext}": fn + b'sscanf(c, "' + b"%d " * (n // 3) + b'%s", b);\n}\n',
            f"literal.{ext}": fn + b"printf(" + b'"a" ' * (n // 4) + b");\n}\n",
            f"deep.{ext}": fn + b"x = " + b"(" * 70_000 + b"gets(b)" + b")" * 70_000 + b";\n}\n",
        }
    result = run_isolated(
        "t_codebase_measured", _item(_zip(repo)), 30, 512 * MB, "strict", extra_modules=HELPERS
    )
    stats = json.loads(result.findings[0].evidence)
    truncated = stats["findings"].get("code.truncated", "")
    print(
        f"\n[measured] {sys.platform} strict 512 MB, C/C++ match-heavy files: "
        f"engine {stats['seconds']:.2f} s, peak RSS {stats['rss_peak'] / MB:.1f} MB, {truncated}"
    )
    assert stats["rss_peak"] < 512 * MB and stats["seconds"] < 18
    for rule_id in ("c.gets", "c.printf_format_string", "c.system_popen", "c.scanf_unbounded"):
        assert rule_id in stats["findings"], rule_id
    assert "rule_cap" in truncated and "deadline" not in truncated


_GO_HEADER = b"""package m

import (
\t"crypto/md5"
\t"crypto/sha1"
\t"crypto/tls"
\t"database/sql"
\t"errors"
\t"fmt"
\t"os/exec"
\t"sync/atomic"
\t"unsafe"
)

// Safe-shaped code that names every rule's trigger words; math/rand is only named here.
var _ = md5.Size + sha1.Size
"""
_GO_UNIT = b"""
func handle(db *sql.DB, in string, n int, w http.ResponseWriter, origin string) error {
\tout, err := exec.Command("ls", "-l", in).Output()
\tif err != nil {
\t\treturn errors.New("listing failed")
\t}
\t_ = exec.CommandContext(ctx, "sh", "-c", "ls -l")
\trows, err := db.Query("SELECT a FROM t WHERE b = ?", in)
\t_, err = db.ExecContext(ctx, "DELETE FROM t WHERE id = $1", n)
\t_ = db.QueryRow(fmt.Sprintf("SELECT %d", 1))
\tcfg := &tls.Config{InsecureSkipVerify: false, MinVersion: tls.VersionTLS12}
\tcfg.InsecureSkipVerify = false
\tvar p atomic.Pointer[int]
\t_ = fmt.Sprintf("%d %v %v %d %v", len(out), rows, cfg, unsafe.Sizeof(n), &p)
\t// Not "0.0.0.0: or "[::]: addresses, VersionTLS10, VersionTLS11 or VersionSSL30, crypto/des
\t// or crypto/rc4 ciphers, SigningMethodNone or UnsafeAllowNoneSignatureType.
\t_ = http.ListenAndServe("127.0.0.1:8080", nil)
\t_ = cors.New(cors.Options{AllowedOrigins: origins, AllowCredentials: true})
\tw.Header().Set("Access-Control-Allow-Origin", origin)
\tcfg.MinVersion = tls.VersionTLS12
\tblock, _ := aes.NewCipher(in)
\thttp.SetCookie(w, &http.Cookie{Name: "sid", Value: in, Secure: true, HttpOnly: true})
\t_ = jwt.NewWithClaims(jwt.SigningMethodHS256, block)
\treturn err
}
"""


def _go_heavy_repository() -> bytes:
    # 1000 Go files of about 49 KB, each naming every rule's trigger words (so no rule is
    # skipped by its word filter) in safe-shaped code, plus one md5.Sum call.
    units = _GO_UNIT * ((49_000 - len(_GO_HEADER)) // len(_GO_UNIT))
    body = _GO_HEADER + units + b"func w(b []byte) { _ = md5.Sum(b) }\n"
    files = {f"repo/src/m{i:03d}.go": body for i in range(1000)}
    assert 45 * MB < sum(len(d) for d in files.values()) <= 50 * MB
    return _zip(files)


def test_go_heavy_unit_is_safe_shaped() -> None:
    from tervon.engines.codebase.lang_go import RULES as GO_RULES
    from tervon.engines.codebase.lang_go import scan as scan_go
    from tervon.engines.codebase.parsers import parse

    source = _GO_HEADER + _GO_UNIT
    tree = parse("go", source)
    assert not tree.root_node.has_error
    assert scan_go(tree, source, Budget(60)) == []
    assert all(w.encode() in source for rule in GO_RULES for w in rule.words)


@linux_only
def test_go_heavy_repository_in_strict_child() -> None:
    data = _go_heavy_repository()
    t0 = time.perf_counter()
    result = run_isolated(
        "t_codebase_measured", _item(data), 30, 512 * MB, "strict", extra_modules=HELPERS
    )
    seconds = time.perf_counter() - t0
    stats = json.loads(result.findings[0].evidence)
    truncated = stats["findings"].get("code.truncated", "")
    print(
        f"\n[measured] {sys.platform} strict 512 MB, Go-heavy repository: "
        f"{seconds:.2f} s wall, engine {stats['seconds']:.2f} s, "
        f"peak RSS {stats['rss_peak'] / MB:.1f} MB, truncated: {truncated}"
    )
    assert seconds < 30 and stats["rss_peak"] < 512 * MB
    assert "go.weak_hash" in stats["findings"]  # the one vulnerable line of the files read
    # 1000 hits, 300 listed: finding_cap 700. On a slow or loaded machine the deadline may cut
    # files (counted), so fewer hits and a smaller cap (or none).
    if "deadline" not in truncated:
        assert truncated == "Skipped: finding_cap 700"
    else:
        assert re.fullmatch(r"Skipped: deadline \d+(, finding_cap \d+)?", truncated)


@linux_only
def test_go_match_heavy_files_in_strict_child() -> None:
    # Files of about 1 MB that make many query matches, long argument lists and literal chains,
    # many imports or deep trees for the Go rules, each holding the rule's trigger word.
    n = 990_000
    head = b'package m\nimport ("crypto/md5"; "fmt"; "os/exec"; "unsafe")\nfunc f(c string) {\n'
    many = b"; ".join(b'"p/x%d"' % i for i in range(n // 12))
    repo = {
        "unsafe.go": head + b"unsafe.Pointer(p)\n" * (n // 18) + b"}\n",
        "tls.go": head + b"cfg.InsecureSkipVerify = true\n" * (n // 30) + b"}\n",
        "new.go": head + b"errors.New(c)\n" * (n // 14) + b"md5.New()\n}\n",
        "comments.go": head + b"exec.Command(" + b"/**/ " * (n // 5) + b'"sh", "-c", c)\n}\n',
        "sprintf.go": head + b'db.Query(fmt.Sprintf("x", ' + b'"a", ' * (n // 5) + b"c))\n}\n",
        "chain.go": head + b'exec.Command("sh", "-c", ' + b'"a" + ' * (n // 6) + b'"a")\n}\n',
        "imports.go": b'package m\nimport ("math/rand"; ' + many + b'; "crypto/rand")\n',
        "deep.go": head + b"x = " + b"(" * 70_000 + b"unsafe.Pointer(b)" + b")" * 70_000 + b"\n}\n",
    }
    assert all(len(d) <= MB for d in repo.values())
    result = run_isolated(
        "t_codebase_measured", _item(_zip(repo)), 30, 512 * MB, "strict", extra_modules=HELPERS
    )
    stats = json.loads(result.findings[0].evidence)
    truncated = stats["findings"].get("code.truncated", "")
    print(
        f"\n[measured] {sys.platform} strict 512 MB, Go match-heavy files: "
        f"engine {stats['seconds']:.2f} s, peak RSS {stats['rss_peak'] / MB:.1f} MB, {truncated}"
    )
    assert stats["rss_peak"] < 512 * MB and stats["seconds"] < 18
    for rule_id in (
        "go.unsafe_pointer",
        "go.tls_insecure_skip_verify",
        "go.exec_command_shell",
        "go.sql_concat",
    ):
        assert rule_id in stats["findings"], rule_id
    assert "go.math_rand_secret" not in stats["findings"]  # crypto/rand is past the cap
    for reason in ("rule_cap", "import_cap", "too_deep"):
        assert reason in truncated, reason
    assert "deadline" not in truncated


_PHP_UNIT = b"""<?php
// Safe-shaped code that names every rule's trigger words (MD5, SHA1, Md5, Sha1 only here): no
// `$x` backticks, no 0.0.0.0, [::], '::' or "::" listen address, no ACCESS-CONTROL- or
// ALLOW-CREDENTIALS header set to *.
class Handler
{
    public function handle($db, $ch, array $in, string $id): array
    {
        $out = exec('ls -l') . system('uptime') . shell_exec('id');
        passthru('date', $code);
        $p = popen('ls', 'r');
        $q = proc_open(['ls', $in['dir']], [], $pipes);
        $v = eval('return 1;');
        $o = unserialize($in['data'], ['allowed_classes' => false]);
        include 'header.php';
        require_once __DIR__ . '/../vendor/autoload.php';
        $r = $db->query('SELECT * FROM t WHERE id = ' . (int) PHP_INT_SIZE);
        $s = $db->prepare('SELECT * FROM t WHERE id = ?');
        $s->execute([$id]);
        $etag = md5($in['body']) . sha1($id);
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
        curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
        $opts = ['verify' => '/etc/ssl/ca.pem', 'ssl' => ['verify_peer' => true]];
        $n = mt_rand(1, 6) + rand(1, 6) + strlen(uniqid());
        header('Access-Control-Allow-Origin: https://a.example');
        header('Access-Control-Allow-Credentials: true');
        curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
        $ctx = ['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT]];
        setcookie('sid', $id, ['secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
        $c = openssl_encrypt($id, 'aes-256-gcm', $in['key'], 0, $in['iv'], $tag);
        $m = MCRYPT_RIJNDAEL_128;
        $srv = stream_socket_server('tcp://127.0.0.1:8000', $errno, $errstr);
        return [$out, $p, $q, $v, $o, $r, $s, $etag, $opts, $n, $ctx, $c, $m, $srv, $code];
    }
}
"""


def _php_heavy_repository() -> bytes:
    # 1000 PHP files of about 49 KB, each naming every rule's trigger words (so no rule is
    # skipped by its word filter) in safe-shaped code, plus one eval call.
    rest = _PHP_UNIT.removeprefix(b"<?php\n")  # one <?php tag: a second one is an error
    body = b"<?php\n" + rest * ((49_000 - 6) // len(rest)) + b"eval($code);\n"
    files = {f"repo/src/m{i:03d}.php": body for i in range(1000)}
    assert 45 * MB < sum(len(d) for d in files.values()) <= 50 * MB
    return _zip(files)


def test_php_heavy_unit_is_safe_shaped() -> None:
    from tervon.engines.codebase.lang_php import RULES as PHP_RULES
    from tervon.engines.codebase.lang_php import scan as scan_php
    from tervon.engines.codebase.parsers import parse

    tree = parse("php", _PHP_UNIT)
    assert not tree.root_node.has_error
    assert scan_php(tree, _PHP_UNIT, Budget(60)) == []
    assert all(w.encode() in _PHP_UNIT for rule in PHP_RULES for w in rule.words)


@linux_only
def test_php_heavy_repository_in_strict_child() -> None:
    data = _php_heavy_repository()
    t0 = time.perf_counter()
    result = run_isolated(
        "t_codebase_measured", _item(data), 30, 512 * MB, "strict", extra_modules=HELPERS
    )
    seconds = time.perf_counter() - t0
    stats = json.loads(result.findings[0].evidence)
    truncated = stats["findings"].get("code.truncated", "")
    print(
        f"\n[measured] {sys.platform} strict 512 MB, PHP-heavy repository: "
        f"{seconds:.2f} s wall, engine {stats['seconds']:.2f} s, "
        f"peak RSS {stats['rss_peak'] / MB:.1f} MB, truncated: {truncated}"
    )
    assert seconds < 30 and stats["rss_peak"] < 512 * MB
    assert "php.eval" in stats["findings"]  # the one vulnerable line of the files read
    # 1000 hits, 300 listed: finding_cap 700. On a slow or loaded machine the deadline may cut
    # files (counted), so fewer hits and a smaller cap (or none).
    if "deadline" not in truncated:
        assert truncated == "Skipped: finding_cap 700"
    else:
        assert re.fullmatch(r"Skipped: deadline \d+(, finding_cap \d+)?", truncated)


@linux_only
def test_php_match_heavy_files_in_strict_child() -> None:
    # Files of about 1 MB that make many query matches, long argument and array lists, nested
    # walks or deep trees for the PHP rules, each holding the rule's trigger word.
    n = 990_000
    head = b"<?php\nfunction makeToken($c) {\n"
    repo = {
        "eval.php": head + b"eval($c);\n" * (n // 10) + b"}\n",
        "comments.php": head + b"exec(" + b"/**/ " * (n // 5) + b"$c);\n}\n",
        "args.php": head + b"exec($c, " + b"$a, " * (n // 4) + b"$a);\n}\n",
        "items.php": head + b"setcookie('s', $c, [" + b"'a' => 1, " * (n // 10) + b"]);\n}\n",
        "nested.php": head
        + b"md5(" * 1_000
        + b"'a' . " * (n // 7)
        + b"'a'"
        + b")" * 1_000
        + b";\n}\n",
        "random.php": head + b"$x = rand();\n" * (n // 13) + b"}\n",
        "deep.php": head + b"$x = " + b"(" * 70_000 + b"eval($c)" + b")" * 70_000 + b";\n}\n",
    }
    assert all(len(d) <= MB for d in repo.values())
    result = run_isolated(
        "t_codebase_measured", _item(_zip(repo)), 30, 512 * MB, "strict", extra_modules=HELPERS
    )
    stats = json.loads(result.findings[0].evidence)
    truncated = stats["findings"].get("code.truncated", "")
    print(
        f"\n[measured] {sys.platform} strict 512 MB, PHP match-heavy files: "
        f"engine {stats['seconds']:.2f} s, peak RSS {stats['rss_peak'] / MB:.1f} MB, {truncated}"
    )
    assert stats["rss_peak"] < 512 * MB and stats["seconds"] < 18
    for rule_id in ("php.eval", "php.shell_exec", "php.insecure_random"):
        assert rule_id in stats["findings"], rule_id
    for reason in ("rule_cap", "too_deep"):
        assert reason in truncated, reason
    assert "deadline" not in truncated


_RUBY_UNIT = b"""# Safe-shaped code that names every rule's trigger words: no 0.0.0.0, [::], '::'
# or "::" listen address, no interpolation in backticks or %x, no ACCESS-CONTROL- origin set to any
# with REDENTIALS, no MD5, SHA1, md5, sha1, Md5 or Sha1 digest and no VERIFY_NONE.
class Handler
  def handle(params, conn, http, key, token)
    v = eval('1 + 1')
    params.instance_eval { @name }
    ok = system('ls', '-l', params[:dir])
    pid = Process.spawn('make', params[:target])
    out, st = Open3.capture2('git', 'log', params[:ref])
    io = IO.popen(['grep', params[:q], 'log.txt'])
    up = `uptime` + %x(date)
    copy = Marshal.load(Marshal.dump(params))
    cfg = YAML.safe_load(params[:y]) || Psych.load('a: 1')
    users = User.where('name = ?', params[:name]).where.not(role: 'x').order(created_at: :desc)
    users = users.group(:role).having('count(*) > ?', 1).joins(:posts).from('users')
    ids = users.select(:id).pluck(:id) + [User.find_by(email: params[:e]), User.exists?(1)]
    User.where(id: ids).update_all(seen: true) && User.where(id: 0).delete_all
    rows = conn.exec_query('SELECT 1') + conn.query('SELECT 2') + [Arel.sql('id ASC')]
    http.verify_mode = OpenSSL::SSL::VERIFY_PEER
    c = Faraday.new(params[:url], ssl: { verify: true })
    h = Digest::SHA256.hexdigest(params[:body]) + OpenSSL::Digest.new('sha256').to_s
    origins 'https://a.example'
    headers['Access-Control-Allow-Origin'] = ORIGIN
    response.set_header('Access-Control-Allow-Credentials', 'true')
    cookies[:sid] = { value: token, secure: true, httponly: true }
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION
    cipher = OpenSSL::Cipher.new('aes-256-gcm')
    set :bind, '127.0.0.1'
    server = TCPServer.new('127.0.0.1', 8080)
    payload = JWT.decode(token, key, true, algorithm: 'HS256')
    [v, ok, pid, out, st, io, up, copy, cfg, ids, rows, c, h, ctx, cipher, server, payload]
  end
end
"""


def _ruby_heavy_repository() -> bytes:
    # 1000 Ruby files of about 49 KB, each naming every rule's trigger words (so no rule is
    # skipped by its word filter) in safe-shaped code, plus one eval call.
    body = _RUBY_UNIT * (49_000 // len(_RUBY_UNIT)) + b"eval(code)\n"
    files = {f"repo/app/m{i:03d}.rb": body for i in range(1000)}
    assert 45 * MB < sum(len(d) for d in files.values()) <= 50 * MB
    return _zip(files)


def test_ruby_heavy_unit_is_safe_shaped() -> None:
    from tervon.engines.codebase.lang_ruby import RULES as RUBY_RULES
    from tervon.engines.codebase.lang_ruby import scan as scan_ruby
    from tervon.engines.codebase.parsers import parse

    tree = parse("ruby", _RUBY_UNIT)
    assert not tree.root_node.has_error
    assert scan_ruby(tree, _RUBY_UNIT, Budget(60)) == []
    assert all(w.encode() in _RUBY_UNIT for rule in RUBY_RULES for w in rule.words)


@linux_only
def test_ruby_heavy_repository_in_strict_child() -> None:
    data = _ruby_heavy_repository()
    t0 = time.perf_counter()
    result = run_isolated(
        "t_codebase_measured", _item(data), 30, 512 * MB, "strict", extra_modules=HELPERS
    )
    seconds = time.perf_counter() - t0
    stats = json.loads(result.findings[0].evidence)
    truncated = stats["findings"].get("code.truncated", "")
    print(
        f"\n[measured] {sys.platform} strict 512 MB, Ruby-heavy repository: "
        f"{seconds:.2f} s wall, engine {stats['seconds']:.2f} s, "
        f"peak RSS {stats['rss_peak'] / MB:.1f} MB, truncated: {truncated}"
    )
    assert seconds < 30 and stats["rss_peak"] < 512 * MB
    assert "rb.eval" in stats["findings"]  # the one vulnerable line of the files read
    # 1000 hits, 300 listed: finding_cap 700. On a slow or loaded machine the deadline may cut
    # files (counted), so fewer hits and a smaller cap (or none).
    if "deadline" not in truncated:
        assert truncated == "Skipped: finding_cap 700"
    else:
        assert re.fullmatch(r"Skipped: deadline \d+(, finding_cap \d+)?", truncated)


@linux_only
def test_ruby_match_heavy_files_in_strict_child() -> None:
    # Files of about 1 MB that make many query matches, long argument and pair lists, nested
    # walks, ancestor searches or deep trees for the Ruby rules, each holding the trigger word.
    n = 990_000
    inner = b"'a' + " * (n // 12) + b"'a'"
    for _ in range(1_000):
        inner = b"`#{" + inner + b"}`"
    repo = {
        "eval.rb": b"eval(c)\n" * (n // 8),
        "comments.rb": b"system(" + b"\n# c" * (n // 4) + b'\n"ls #{d}")\n',
        "args.rb": b'system("ls #{d}", ' + b"a, " * (n // 3) + b"a)\n",
        "pairs.rb": b"JWT.decode(t, k, true, {" + b"a: 1, " * (n // 6) + b"})\n",
        "nested.rb": inner + b"\n",
        "cookies.rb": b"cookies[:a] = { secure: false }\n" * (n // 32),
        "flags.rb": b"x = { secure: false }\n" * (n // 22),
        "deep.rb": b"x = " + b"[" * 70_000 + b"eval(c)" + b"]" * 70_000 + b"\n",
    }
    assert all(len(d) <= MB for d in repo.values())
    result = run_isolated(
        "t_codebase_measured", _item(_zip(repo)), 30, 512 * MB, "strict", extra_modules=HELPERS
    )
    stats = json.loads(result.findings[0].evidence)
    truncated = stats["findings"].get("code.truncated", "")
    print(
        f"\n[measured] {sys.platform} strict 512 MB, Ruby match-heavy files: "
        f"engine {stats['seconds']:.2f} s, peak RSS {stats['rss_peak'] / MB:.1f} MB, {truncated}"
    )
    assert stats["rss_peak"] < 512 * MB and stats["seconds"] < 18
    for rule_id in ("rb.eval", "rb.shell_interpolation", "rb.cookie_insecure"):
        assert rule_id in stats["findings"], rule_id
    for reason in ("rule_cap", "too_deep"):
        assert reason in truncated, reason
    assert "deadline" not in truncated


_RUST_UNIT = b"""// Safe-shaped code that names every rule's trigger words: no unsafe block,
// no 0.0.0.0, [::], "::", UNSPECIFIED, 0, 0, 0, 0 or 0,0,0,0 listen address,
// no origin open to any with REDENTIALS (no permissive or send_wildcard), no md5,
// Md5, sha1 or Sha1 digest, no Des, Tdes, Rc2, Rc4, Blowfish, Cast5, Idea or ecb::
// cipher, no insecure_disable or dangerous_insecure.
pub async fn handle(cmd: &str, id: i64, conn: &Connection, pool: &PgPool, v: String) -> R {
    let o = Command::new("ls").arg("-l").arg(cmd).output()?;
    let s = Command::new("sh").arg("-c").arg("uptime").status()?;
    let c = reqwest::Client::builder().danger_accept_invalid_certs(false).build()?;
    b.set_verify(SslVerifyMode::PEER);
    let d = Sha256::digest(cmd.as_bytes());
    let h = hash(MessageDigest::sha256(), cmd.as_bytes())?;
    conn.execute("DELETE FROM t WHERE id = ?1", [id])?;
    let r = sqlx::query("SELECT * FROM t WHERE id = $1").bind(id).fetch_all(pool).await?;
    let q = conn.query(&format!("SELECT count(*) FROM {}", TABLE), &[])?;
    let l = TcpListener::bind("127.0.0.1:8080").await?;
    let a = SocketAddr::from(([127, 0, 0, 1], 3000));
    let cors = CorsLayer::new().allow_origin(origin.parse::<HeaderValue>()?).allow_methods(Any);
    let cors = cors.allow_credentials(true);
    headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("https://a.example"));
    let k = Cookie::build(("sid", v)).secure(true).http_only(true).build();
    let m = SessionManagerLayer::new(store).with_secure(true);
    b.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    let t = TlsConnector::builder().min_protocol_version(Some(Protocol::Tlsv12)).build()?;
    let e = encrypt(Cipher::aes_256_gcm(), key, Some(iv), data)?;
    let x = cbc::Encryptor::<Aes256>::new(&key.into(), &iv.into());
    let claims = decode::<Claims>(&token, &key, &Validation::new(Algorithm::HS256))?;
    Ok((o, s, c, d, h, r, q, l, a, cors, k, m, t, e, x, claims))
}
"""


def _rust_heavy_repository() -> bytes:
    # 1000 Rust files of about 49 KB, each naming every rule's trigger words (so no rule is
    # skipped by its word filter) in safe-shaped code, plus one unsafe block.
    body = _RUST_UNIT * (49_000 // len(_RUST_UNIT)) + b"pub fn z() { unsafe { x() } }\n"
    files = {f"repo/src/m{i:03d}.rs": body for i in range(1000)}
    assert 45 * MB < sum(len(d) for d in files.values()) <= 50 * MB
    return _zip(files)


def test_rust_heavy_unit_is_safe_shaped() -> None:
    from tervon.engines.codebase.lang_rust import RULES as RUST_RULES
    from tervon.engines.codebase.lang_rust import scan as scan_rust
    from tervon.engines.codebase.parsers import parse

    tree = parse("rust", _RUST_UNIT)
    assert not tree.root_node.has_error
    assert scan_rust(tree, _RUST_UNIT, Budget(60)) == []
    assert all(w.encode() in _RUST_UNIT for rule in RUST_RULES for w in rule.words)


@linux_only
def test_rust_heavy_repository_in_strict_child() -> None:
    data = _rust_heavy_repository()
    t0 = time.perf_counter()
    result = run_isolated(
        "t_codebase_measured", _item(data), 30, 512 * MB, "strict", extra_modules=HELPERS
    )
    seconds = time.perf_counter() - t0
    stats = json.loads(result.findings[0].evidence)
    truncated = stats["findings"].get("code.truncated", "")
    print(
        f"\n[measured] {sys.platform} strict 512 MB, Rust-heavy repository: "
        f"{seconds:.2f} s wall, engine {stats['seconds']:.2f} s, "
        f"peak RSS {stats['rss_peak'] / MB:.1f} MB, truncated: {truncated}"
    )
    assert seconds < 30 and stats["rss_peak"] < 512 * MB
    assert "rust.unsafe_block" in stats["findings"]  # the one unsafe block of the files read
    # 1000 hits, 300 listed: finding_cap 700. On a slow or loaded machine the deadline may cut
    # files (counted), so fewer hits and a smaller cap (or none).
    if "deadline" not in truncated:
        assert truncated == "Skipped: finding_cap 700"
    else:
        assert re.fullmatch(r"Skipped: deadline \d+(, finding_cap \d+)?", truncated)


@linux_only
def test_rust_match_heavy_files_in_strict_child() -> None:
    # Files of about 1 MB that make many query matches, long argument and token lists, nested
    # walks, matches deep in nested blocks or deep trees for the Rust rules, each holding the
    # trigger word. (A 1 MB method chain is left out: the method-call query grows with the
    # square of a chain's length in every language and reaches the deadline, counted.)
    n = 990_000
    inner = b'"a", ' * (n // 12) + b'"a"'
    for _ in range(200):
        inner = b'"{}", (' + inner + b")"
    calls = b"x.secure(false); y.bind(z); w.allow_origin(o); " * (n // 60)
    repo = {
        "unsafe.rs": b"fn f() {\n" + b"unsafe { g() }\n" * (n // 15) + b"}\n",
        "args.rs": b'fn f() { Command::new("sh").args(["-c", ' + b'"a", ' * (n // 5) + b"c]); }\n",
        "format.rs": b"fn f() { conn.execute(&format!(" + inner + b"), []); }\n",
        "cookies.rs": b"fn f() {\n" + b"cookie.set_secure(false);\n" * (n // 26) + b"}\n",
        "blocks.rs": b"fn f() {" + b"{" * 20_000 + calls + b"}" * 20_000 + b"}\n",
        "deep.rs": b"fn f() { let x = "
        + b"(" * 70_000
        + b"unsafe { g() }"
        + b")" * 70_000
        + b"; }\n",
    }
    assert all(len(d) <= MB for d in repo.values())
    result = run_isolated(
        "t_codebase_measured", _item(_zip(repo)), 30, 512 * MB, "strict", extra_modules=HELPERS
    )
    stats = json.loads(result.findings[0].evidence)
    truncated = stats["findings"].get("code.truncated", "")
    print(
        f"\n[measured] {sys.platform} strict 512 MB, Rust match-heavy files: "
        f"engine {stats['seconds']:.2f} s, peak RSS {stats['rss_peak'] / MB:.1f} MB, {truncated}"
    )
    assert stats["rss_peak"] < 512 * MB and stats["seconds"] < 18
    for rule_id in ("rust.unsafe_block", "rust.cookie_insecure"):
        assert rule_id in stats["findings"], rule_id
    for reason in ("rule_cap", "too_deep"):
        assert reason in truncated, reason
    assert "deadline" not in truncated


def _fill(head: bytes, entry: bytes, tail: bytes, n: int) -> bytes:
    """head, then `entry % (i, i)` for i = 0, 1, ... while it stays under n bytes, then tail."""
    parts, size, i = [head], len(head) + len(tail), 0
    while size + len(entry) + 12 < n:
        parts.append(piece := entry % (i, i))
        size += len(piece)
        i += 1
    return b"".join([*parts, tail])


def _manifest_heavy_repository() -> bytes:
    # 48 manifests of about 1 MB, 12 per format, every package name different (so the
    # de-duplication dict grows and every entry past the cap is counted), plus hostile ones:
    # deep JSON, deep XML and a billion-laughs pom.
    n = 990_000
    files: dict[str, bytes] = {}
    for f in range(12):
        files[f"repo/py{f:02d}/requirements.txt"] = _fill(b"", b"r%d-%%d==1.%%d\n" % f, b"", n)
        files[f"repo/js{f:02d}/package.json"] = _fill(
            b'{"dependencies": {"x": "1"', b', "j%d-%%d": "^1.%%d"' % f, b"}}", n
        )
        files[f"repo/go{f:02d}/go.mod"] = _fill(
            b"module m\nrequire (\n", b"\tex.invalid/g%d/m%%d v1.0.%%d\n" % f, b")\n", n
        )
        dep = b"<dependency><groupId>g%d</groupId><artifactId>a%%d</artifactId>" % f
        files[f"repo/mv{f:02d}/pom.xml"] = _fill(
            b"<project><dependencies>",
            dep + b"<version>1.%d</version></dependency>",
            b"</dependencies></project>",
            n,
        )
    files["repo/deep/package.json"] = b"[" * (n // 2) + b"]" * (n // 2)
    files["repo/deep/pom.xml"] = (
        b"<project>" + b"<a>" * (n // 8) + b"</a>" * (n // 8) + b"</project>"
    )
    laughs = b'<!DOCTYPE l [<!ENTITY a "aaaaaaaaaa">' + b"".join(
        b'<!ENTITY a%d "%s">' % (i, (b"&a%d;" % (i - 1)) * 10) for i in range(1, 10)
    )
    files["repo/laughs/pom.xml"] = laughs.replace(b"&a0;", b"&a;") + b"]><project>&a9;</project>"
    assert all(len(d) <= MB for d in files.values())
    assert 45 * MB < sum(len(d) for d in files.values()) <= 50 * MB
    return _zip(files)


@linux_only
def test_manifest_heavy_repository_in_strict_child() -> None:
    data = _manifest_heavy_repository()
    t0 = time.perf_counter()
    result = run_isolated(
        "t_codebase_measured", _item(data), 30, 512 * MB, "strict", extra_modules=HELPERS
    )
    seconds = time.perf_counter() - t0
    stats = json.loads(result.findings[0].evidence)
    truncated = stats["findings"].get("code.truncated", "")
    print(
        f"\n[measured] {sys.platform} strict 512 MB, manifest-heavy repository: "
        f"{seconds:.2f} s wall, engine {stats['seconds']:.2f} s, "
        f"peak RSS {stats['rss_peak'] / MB:.1f} MB, indicators {stats['indicators']}, "
        f"{truncated}; {stats['findings'].get('code.dependencies')}"
    )
    assert seconds < 30 and stats["rss_peak"] < 512 * MB
    assert stats["indicators"] == 5000
    assert "manifest_error 2" in truncated  # deep JSON and the DTD; deep XML parses, no packages
    assert "package_cap" in truncated
    if "deadline" not in truncated:
        assert stats["seconds"] < 18


def _selection_repo() -> AnalysisInput:
    files = {f"r/f{i}.py": b"x = 1\n" for i in range(6)}
    files["r/f4.py"] = b'key = "AK' + b'IASYNTHETICTEST000"\n'
    return _item(_zip(files))


def test_member_selection_reads_only_its_range_and_reports_the_member_count() -> None:
    item = replace(_selection_repo(), members=MemberSelection(2, 5))
    result = CodebaseEngine().analyze(item)
    rules = _by_rule(result.findings)
    assert rules["code.inventory"].evidence == "source:python 3"
    assert "secret.aws_access_key" in rules  # f4 is member 4 in sorted order
    assert "code.truncated" not in rules
    assert result.members == 6
    empty = CodebaseEngine().analyze(replace(item, members=MemberSelection(0, 0)))
    assert empty.members == 6 and _by_rule(empty.findings)["code.inventory"].evidence == "No files"
    assert CodebaseEngine().analyze(_selection_repo()).members is None  # only when asked


def test_excluded_members_are_counted_as_engine_crash() -> None:
    item = replace(_selection_repo(), members=MemberSelection(0, 100, (1, 4, 50)))
    rules = _by_rule(CodebaseEngine().analyze(item).findings)
    assert rules["code.inventory"].evidence == "source:python 6"  # excluded ones listed too
    assert "secret.aws_access_key" not in rules  # f4 was excluded, never read
    assert rules["code.truncated"].evidence == "Skipped: engine_crash 2"  # 50 is past the end


@pytest.mark.parametrize(
    "args",
    [(-1, 2), (3, 2), (0, True), ("0", 2), (0, 2, (1,) * 9), (0, 2, (-1,)), (0, 2, ("1",))],
)
def test_member_selection_is_validated(args: tuple[object, ...]) -> None:
    with pytest.raises(ValueError):
        MemberSelection(*args)  # type: ignore[arg-type]


def test_member_selection_and_count_cross_the_child_boundary() -> None:
    item = replace(_selection_repo(), members=MemberSelection(0, 6, (4,)))
    result = run_isolated("codebase", item, 30, 512 * MB, MODE)
    rules = _by_rule(result.findings)
    assert result.members == 6
    assert "secret.aws_access_key" not in rules
    assert rules["code.truncated"].evidence == "Skipped: engine_crash 1"


@pytest.mark.parametrize("raw", [None, "x", [0], [0, 2, "a"], [0, 2, [1] * 9], [5, 1, []], {}])
def test_child_ignores_a_bad_selection_header(raw: object) -> None:
    assert _member_selection(raw) is None
    assert _member_selection([1, 3, [2]]) == MemberSelection(1, 3, (2,))
