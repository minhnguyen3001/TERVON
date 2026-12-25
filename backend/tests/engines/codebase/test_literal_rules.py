"""String-literal network rules (literals.py): clear-text addresses in string literals of the
languages with pattern rules. All code here is synthetic and is only parsed, never run;
the host names are made up (acme-corp.io)."""

import io
import zipfile

import pytest
import tree_sitter

from tervon.engines.base import AnalysisInput, Severity
from tervon.engines.codebase import CodebaseEngine
from tervon.engines.codebase.budget import Budget
from tervon.engines.codebase.literals import MAX_STRING, STRING_NODES, scan_literals
from tervon.engines.codebase.parsers import parse_bounded
from tervon.engines.codebase.patterns import MAX_DEPTH, MAX_EXAMINED, MAX_HITS
from tervon.engines.codebase.rules import RULES
from tervon.intake.types import InputType
from tervon.verdict import verdict

LANGUAGES = ("python", "javascript", "typescript", "java", "c", "cpp", "go", "php", "ruby", "rust")
EXT = {"python": "py", "javascript": "js", "typescript": "ts", "java": "java", "c": "c"}
EXT |= {"cpp": "cpp", "go": "go", "php": "php", "ruby": "rb", "rust": "rs"}


def _tree(language: str, data: bytes) -> tree_sitter.Tree:
    tree = parse_bounded(language, data, 3.0, lambda: False)  # as the engine parses
    assert tree is not None
    return tree


def _wrap(language: str, value: str) -> str:
    """`value` (a string literal as written) on line 2 of a small file in the language."""
    return {
        "python": f"import x\nurl = {value}\n",
        "javascript": f"const x = 1;\nconst url = {value};\n",
        "typescript": f"const x = 1;\nconst url: string = {value};\n",
        "java": f"class A {{\n  String url = {value};\n}}\n",
        "c": f"int x;\nconst char *url = {value};\n",
        "cpp": f"int x;\nauto url = {value};\n",
        "go": f"package main\nvar url = {value}\n",
        "php": f"<?php\n$url = {value};\n",
        "ruby": f"x = 1\nurl = {value}\n",
        "rust": f"fn f() {{}}\nconst URL: &str = {value};\n",
    }[language]


def _hits(language: str, source: str, budget: Budget | None = None) -> list[tuple[str, int]]:
    data = source.encode()
    found = scan_literals(language, _tree(language, data), data, budget or Budget(60))
    return [(h.rule_id, h.line) for h in found]


def test_string_nodes_cover_the_ten_languages() -> None:
    assert set(STRING_NODES) == set(LANGUAGES)
    assert _hits("php", "<?php echo 'ftp://files.acme-corp.io';") == [("net.cleartext_url", 1)]
    # HTML around the PHP blocks is page text, not a string literal.
    assert _hits("php", "<a href='ftp://files.acme-corp.io'>x</a><?php echo 1; ?>\n") == []


@pytest.mark.parametrize(
    "language", ["python", "javascript", "java", "c", "go", "php", "ruby", "rust"]
)
@pytest.mark.parametrize(
    "value", ['"ftp://files.acme-corp.io/pub/data.csv"', '"telnet://router.acme-corp.io:23"']
)
def test_ftp_and_telnet_to_remote_host_fire_low(language: str, value: str) -> None:
    assert _hits(language, _wrap(language, value)) == [("net.cleartext_url", 2)]
    assert RULES["net.cleartext_url"].severity is Severity.LOW
    assert RULES["net.cleartext_url"].cwe == "CWE-319"


@pytest.mark.parametrize("language", LANGUAGES)
def test_plain_http_is_info(language: str) -> None:
    for value in ('"http://api.acme-corp.io/v1/items"', '"HTTP://user@acme-corp.io:8080/"'):
        assert _hits(language, _wrap(language, value)) == [("net.plain_http", 2)], value
    assert _hits(language, _wrap(language, '"https://api.acme-corp.io/"')) == []
    assert RULES["net.plain_http"].severity is Severity.INFO
    assert RULES["net.plain_http"].cwe == "CWE-319"


@pytest.mark.parametrize("language", LANGUAGES)
def test_private_ip_is_info(language: str) -> None:
    for value in ('"10.1.2.3"', '"172.16.5.4"', '"172.31.255.255"', '"192.168.0.10:5432"'):
        assert _hits(language, _wrap(language, value)) == [("net.private_ip", 2)], value
    for value in ('"https://10.0.0.7/api"', '"postgres://u@192.168.1.5:5432/db"'):
        assert _hits(language, _wrap(language, value)) == [("net.private_ip", 2)], value
    both = [("net.plain_http", 2), ("net.private_ip", 2)]
    assert sorted(_hits(language, _wrap(language, '"http://192.168.1.20/status"'))) == both
    for value in ('"172.32.0.1"', '"10.0.0.256"', '"8.8.8.8"', '"v10.1.2.3"', '"10.1.2.3.4"'):
        assert _hits(language, _wrap(language, value)) == [], value
    for value in ('"version 10.1.2.3"', '"1.10.0.1"', '"11.0.0.1"'):
        assert _hits(language, _wrap(language, value)) == [], value
    assert RULES["net.private_ip"].severity is Severity.INFO
    assert RULES["net.private_ip"].cwe == "CWE-1051"


# Review Focus 3, and the other excluded hosts: local, reserved and schema addresses.
NOT_NETWORK = [
    '"http://www.w3.org/2000/svg"',
    '"http://localhost:3000"',
    '"http://LOCALHOST/"',
    '"http://127.0.0.1"',
    '"http://127.10.0.1:8080/x"',
    '"http://[::1]"',
    '"http://[::1]:8080/"',
    '"http://0.0.0.0:8000"',
    '"http://example.com"',
    '"http://api.example.org/v1"',
    '"http://www.example.net"',
    '"http://app.test"',
    '"http://printer.local"',
    '"http://host.example"',
    '"http://nowhere.invalid"',
    '"http://admin.localhost"',
    '"http://schemas.xmlsoap.org/soap/envelope/"',
    '"http://schemas.microsoft.com/office/2006"',
    '"http://purl.org/dc/elements/1.1/"',
    '"http://xmlns.com/foaf/0.1/"',
    '"http://ns.adobe.com/xap/1.0/"',
    '"http://xml.org/sax/features/external-general-entities"',  # XML parser feature names
    '"http://apache.org/xml/features/disallow-doctype-decl"',
    '"ftp://ftp.example.org/pub"',
    '"ftp://localhost/x"',
    '"telnet://127.0.0.1"',
    '"ftp://files.test"',
    '"see http://api.acme-corp.io"',  # an address only counts at the start of the string
    '"http://"',
    '"http:///path"',
    '"http://%s/path"',
]


@pytest.mark.parametrize("language", LANGUAGES)
def test_not_network_literals_do_not_fire(language: str) -> None:
    for value in NOT_NETWORK:
        assert _hits(language, _wrap(language, value)) == [], value


def test_urls_built_from_parts_do_not_fire() -> None:
    assert _hits("python", 'u = "http://" + host\nv = f"http://{host}/x"\n') == []
    assert _hits("ruby", 'u = "ftp://#{host}/x"\nv = "http://" + host\n') == []
    assert _hits("javascript", "const u = `http://${host}/x`;\nconst v = `http://a.${d}`;\n") == []
    assert _hits("go", 'package main\nvar u = "http://" + host\n') == []


def test_xmlns_attribute_values_do_not_fire() -> None:
    jsx = 'const a = <svg xmlns="http://ns.acme-corp.io/x" xmlns:k="http://ns.acme-corp.io/k"/>;\n'
    assert _hits("javascript", jsx) == []
    py = 'a = {"xmlns": "http://ns.acme-corp.io/x"}\nel.set("xmlns", "http://ns.acme-corp.io/x")\n'
    assert _hits("python", py) == []
    assert _hits("javascript", "const o = { xmlns: 'http://ns.acme-corp.io/x' };\n") == []
    # Not an xmlns value: fires.
    assert _hits("javascript", 'const a = <a href="http://acme-corp.io/x"/>;\n') == [
        ("net.plain_http", 1)
    ]
    assert _hits("python", 'a = "http://apache.org/dist/"\n') == [("net.plain_http", 1)]


# A comment line in each language holding every rule's trigger.
COMMENT = {
    "python": "# ftp://files.acme-corp.io http://acme-corp.io 10.1.2.3\nx = 1\n",
    "javascript": "// ftp://files.acme-corp.io\n/* http://acme-corp.io 10.1.2.3 */\nx = 1;\n",
    "typescript": "// ftp://files.acme-corp.io\n/* http://acme-corp.io 10.1.2.3 */\n",
    "java": "// ftp://files.acme-corp.io\n/** http://acme-corp.io 10.1.2.3 */\nclass A {}\n",
    "c": "// ftp://files.acme-corp.io\n/* http://acme-corp.io 10.1.2.3 */\nint x;\n",
    "cpp": "// ftp://files.acme-corp.io\n/* http://acme-corp.io 10.1.2.3 */\nint x;\n",
    "go": "package main\n// ftp://files.acme-corp.io http://acme-corp.io 10.1.2.3\n",
    "php": "<?php\n// ftp://files.acme-corp.io\n/* http://acme-corp.io */\n# 10.1.2.3\n",
    "ruby": "# ftp://files.acme-corp.io\n=begin\nhttp://acme-corp.io 10.1.2.3\n=end\nx = 1\n",
    "rust": "// ftp://files.acme-corp.io\n/* http://acme-corp.io 10.1.2.3 */\nfn f() {}\n",
}


@pytest.mark.parametrize("language", LANGUAGES)
def test_comment_url_does_not_fire(language: str) -> None:
    assert _hits(language, COMMENT[language]) == []


def test_other_string_forms_are_read() -> None:
    assert _hits("python", "a = b'ftp://files.acme-corp.io'\nb = r'telnet://acme-corp.io'\n") == [
        ("net.cleartext_url", 1),
        ("net.cleartext_url", 2),
    ]
    assert _hits("javascript", "const a = `ftp://files.acme-corp.io/x`;\n") == [
        ("net.cleartext_url", 1)
    ]
    assert _hits(
        "java", 'class A { String a = """\n    ftp://files.acme-corp.io\n    """; }\n'
    ) == [("net.cleartext_url", 1)]
    assert _hits("cpp", 'auto a = R"x(ftp://files.acme-corp.io)x";\nauto b = u8"10.0.0.1";\n') == [
        ("net.cleartext_url", 1),
        ("net.private_ip", 2),
    ]
    assert _hits("c", 'const wchar_t *a = L"ftp://files.acme-corp.io";\n') == [
        ("net.cleartext_url", 1)
    ]
    assert _hits("go", "package main\nvar a = `ftp://files.acme-corp.io`\n") == [
        ("net.cleartext_url", 2)
    ]
    rust = 'fn f() {\nlet a = r##"ftp://files.acme-corp.io"##;\nlet b = r#"10.0.0.1"#;\n'
    rust += 'let c = b"telnet://acme-corp.io";\nprintln!("ftp://files.acme-corp.io");\n}\n'
    assert _hits("rust", rust) == [
        ("net.cleartext_url", 2),
        ("net.private_ip", 3),
        ("net.cleartext_url", 4),
        ("net.cleartext_url", 5),  # a string in a macro's arguments
    ]


def test_long_string_skipped() -> None:
    def source(size: int) -> str:
        body = "ftp://files.acme-corp.io/" + "a" * (size - 27)  # with its two quotes
        return f'x = "{body}"\n'

    assert len(source(MAX_STRING)) == MAX_STRING + 5
    budget = Budget(60)
    assert _hits("python", source(MAX_STRING), budget) == [("net.cleartext_url", 1)]
    assert _hits("python", source(MAX_STRING + 1), budget) == []  # not a URL: not counted
    assert budget.skipped == {}


def test_rule_cap_counted() -> None:
    lines = '"http://api.acme-corp.io"\n' * (MAX_HITS + 5)
    budget = Budget(60)
    hits = _hits("python", lines, budget)
    assert hits == [("net.plain_http", n) for n in range(1, MAX_HITS + 1)]
    assert budget.skipped == {"rule_cap": 5}
    # One line of strings: one hit, MAX_EXAMINED looked at, the rest counted.
    line = "x = [" + '"10.0.0.1", ' * (MAX_EXAMINED + 3) + "]\n"
    budget = Budget(60)
    assert _hits("python", line, budget) == [("net.private_ip", 1)]
    assert budget.skipped == {"rule_cap": 3}


def test_deadline_and_depth_are_counted() -> None:
    budget = Budget(0)
    assert _hits("python", 'x = "ftp://files.acme-corp.io"\n', budget) == []
    assert budget.skipped == {"deadline": 1}
    budget = Budget(60)
    assert _hits("python", "x = 1\n", budget) == [] and budget.skipped == {}  # prefilter

    def nested(n: int) -> str:
        return 'a = "ftp://files.acme-corp.io"\nx = ' + "[" * n + '"10.0.0.1"' + "]" * n + "\n"

    budget = Budget(60)
    assert _hits("python", nested(MAX_DEPTH - 10), budget) == [
        ("net.cleartext_url", 1),
        ("net.private_ip", 2),
    ]
    assert budget.skipped == {}
    budget = Budget(60)
    assert _hits("python", nested(MAX_DEPTH + 5), budget) == [("net.cleartext_url", 1)]
    assert budget.skipped == {"too_deep": 1}


def test_secret_line_is_not_shown() -> None:
    data = b'u = "ftp://files.acme-corp.io"; password = "Zx9!qLm2#Rt7vB4k"\n'
    [hit] = scan_literals("python", _tree("python", data), data, Budget(60))
    assert hit.snippet == "(line not shown: it may hold a secret)"


def test_snippets_are_the_line_or_from_a_hit_far_into_it() -> None:
    pad = "a" * 120
    data = f'x = ["ftp://f.acme-corp.io", "10.0.0.1", "{pad}", "http://acme-corp.io"]\n'.encode()
    hits = scan_literals("python", _tree("python", data), data, Budget(60))
    line = data.decode().strip()
    assert [(h.rule_id, h.snippet) for h in hits] == [
        ("net.cleartext_url", line),
        ("net.private_ip", line),  # the same line: one snippet
        ("net.plain_http", '"http://acme-corp.io"]'),  # past 100 bytes in: shown from the hit
    ]


def _zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _analyse(files: dict[str, bytes]) -> dict[str, list[tuple[str | None, int | None]]]:
    item = AnalysisInput(InputType.REPOSITORY, "repo.zip", _zip(files), ())
    out: dict[str, list[tuple[str | None, int | None]]] = {}
    for f in CodebaseEngine().analyze(item).findings:
        out.setdefault(f.rule_id or "", []).append((f.file_path, f.line_start))
    return out


def test_engine_runs_literal_rules_on_every_language() -> None:
    files = {
        f"src/m.{EXT[lang]}": _wrap(lang, '"ftp://files.acme-corp.io"').encode()
        for lang in LANGUAGES
    }
    found = _analyse({**files, "README.md": b"synthetic\n"})  # two top entries: none stripped
    assert sorted(found["net.cleartext_url"]) == sorted((p, 2) for p in files)
    assert set(found) == {"net.cleartext_url", "code.inventory"}


def test_repo_with_only_plain_http_is_not_review() -> None:
    files = {"app/client.py": b'BASE = "http://api.acme-corp.io/v1"\nHOST = "10.0.0.5"\n'}
    item = AnalysisInput(InputType.REPOSITORY, "repo.zip", _zip(files), ())
    findings = CodebaseEngine().analyze(item).findings
    assert {f.rule_id for f in findings} == {"net.plain_http", "net.private_ip", "code.inventory"}
    assert all(f.severity is Severity.INFO for f in findings)
    pairs = [("codebase", f.severity.value) for f in findings]
    assert verdict(pairs, "repository") == "no_rule_matched"
    low = [*pairs, ("codebase", RULES["net.cleartext_url"].severity.value)]
    assert verdict(low, "repository") == "review"


def test_a_file_stopped_by_both_scans_is_counted_once() -> None:
    n = MAX_DEPTH + 5  # the pattern scan and the literal scan each stop at the same depth
    data = b'eval(a)\nu = "ftp://files.acme-corp.io"\nx = ' + b"[" * n + b"eval(b)" + b"]" * n
    item = AnalysisInput(InputType.REPOSITORY, "r.zip", _zip({"deep.py": data + b"\n"}), ())
    findings = {f.rule_id: f for f in CodebaseEngine().analyze(item).findings}
    assert findings["net.cleartext_url"].line_start == 2
    assert findings["code.truncated"].evidence == "Skipped: long_line 1, too_deep 1"  # not 2


def test_cleartext_url_in_test_folders_is_info_and_does_not_make_review() -> None:
    data = b'MIRROR = "ftp://files.acme-corp.io/pub"\n'
    item = AnalysisInput(InputType.REPOSITORY, "r.zip", _zip({"tests/fixtures/m.py": data}), ())
    findings = [f for f in CodebaseEngine().analyze(item).findings if f.rule_id != "code.inventory"]
    assert [(f.rule_id, f.severity) for f in findings] == [
        ("net.cleartext_url.test_path", Severity.INFO)
    ]
    assert verdict([("codebase", f.severity.value) for f in findings], "repository") == (
        "no_rule_matched"
    )
    twin = RULES["net.cleartext_url.test_path"]
    assert twin.cwe == RULES["net.cleartext_url"].cwe and "test, spec, fixture" in twin.plain
    item = AnalysisInput(InputType.REPOSITORY, "r.zip", _zip({"src/m.py": data}), ())
    found = {f.rule_id for f in CodebaseEngine().analyze(item).findings}
    assert "net.cleartext_url" in found  # outside test folders it stays LOW


def test_network_families_have_the_network_category_and_the_rest_code() -> None:
    families = {
        "bind_all_interfaces",
        "cors_any_origin_credentials",
        "cors_any_origin",
        "tls_old_version",
        "cookie_insecure",
    }
    for rule_id, rule in RULES.items():
        family = rule_id.split(".")[1]
        if rule_id.startswith("secret."):
            continue
        want = "network" if family in families or rule_id.startswith("net.") else "code"
        assert rule.category == want, rule_id
