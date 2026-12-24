"""C and C++ pattern rules: each vulnerable snippet fires on its line in both grammars, its
safe-shaped twin does not, and the near misses below pin what is (and is not) detected. All
code here is synthetic and is only parsed, never run."""

import io
import time
import zipfile

import pytest
import tree_sitter

from tervon.engines.base import AnalysisInput, Severity
from tervon.engines.codebase import CodebaseEngine
from tervon.engines.codebase.budget import Budget
from tervon.engines.codebase.lang_c import RULES as C_RULES
from tervon.engines.codebase.lang_c import scan
from tervon.engines.codebase.parsers import parse_bounded
from tervon.engines.codebase.rules import RULES
from tervon.intake.types import InputType

LANGUAGES = ("c", "cpp")


def _tree(language: str, data: bytes) -> tree_sitter.Tree:
    tree = parse_bounded(language, data, 3.0, lambda: False)  # as the engine parses
    assert tree is not None
    return tree


def _scan(source: str, language: str = "c", budget: Budget | None = None) -> list[tuple[str, int]]:
    data = source.encode()
    hits = scan(language, _tree(language, data), data, budget or Budget(60))
    return [(h.rule_id, h.line) for h in hits]


def _fn(body: str) -> str:
    """`body` (one or more lines) inside a function; its first line is line 2."""
    return f"void m(char *c, FILE *f, char *buf, va_list ap) {{\n{body}\n}}\n"


# (rule id, vulnerable code, its safe-shaped twin); the vulnerable line is line 2.
CASES = [
    ("c.gets", _fn("gets(buf);"), _fn("fgets(buf, sizeof buf, stdin);")),
    ("c.strcpy_strcat", _fn("strcpy(buf, c);"), _fn("strncpy(buf, c, sizeof buf - 1);")),
    ("c.strcpy_strcat", _fn("strcat(buf, c);"), _fn("strncat(buf, c, 9);")),
    ("c.strcpy_strcat", _fn("char *e = stpcpy(buf, c);"), _fn("char *e = stpncpy(buf, c, 9);")),
    ("c.strcpy_strcat", _fn("wcscpy(w, c);"), _fn("wcsncpy(w, c, 9);")),
    ("c.sprintf", _fn('sprintf(buf, "%s", c);'), _fn('snprintf(buf, sizeof buf, "%s", c);')),
    ("c.sprintf", _fn("vsprintf(buf, c, ap);"), _fn("vsnprintf(buf, 10, c, ap);")),
    ("c.scanf_unbounded", _fn('scanf("%s", buf);'), _fn('scanf("%31s", buf);')),
    (
        "c.scanf_unbounded",
        _fn('sscanf(c, "%d %s", &n, buf);'),
        _fn('sscanf(c, "%d %9s", &n, buf);'),
    ),
    ("c.scanf_unbounded", _fn('fscanf(f, "%[^\\n]", buf);'), _fn('fscanf(f, "%99[^\\n]", buf);')),
    ("c.system_popen", _fn("system(c);"), _fn('system("ls -l");')),
    ("c.system_popen", _fn('FILE *p = popen(c, "r");'), _fn('FILE *p = popen("ls" " -l", "r");')),
    ("c.printf_format_string", _fn("printf(c);"), _fn('printf("%s", c);')),
    ("c.printf_format_string", _fn("fprintf(f, c);"), _fn('fprintf(f, "%s", c);')),
    ("c.printf_format_string", _fn("syslog(LOG_ERR, c);"), _fn('syslog(LOG_ERR, "%s", c);')),
    ("c.tmpnam_mktemp", _fn("char *t = tmpnam(NULL);"), _fn("FILE *t = tmpfile();")),
    ("c.tmpnam_mktemp", _fn("mktemp(c);"), _fn("int fd = mkstemp(c);")),
    ("c.tmpnam_mktemp", _fn('char *t = tempnam("/tmp", "x");'), _fn("char *t = mkdtemp(c);")),
    (
        "c.bind_all_interfaces",
        _fn("addr.sin_addr.s_addr = htonl(INADDR_ANY);"),
        _fn("addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);"),
    ),
    (
        "c.bind_all_interfaces",
        _fn("a6.sin6_addr = in6addr_any;"),
        _fn("a6.sin6_addr = in6addr_loopback;"),
    ),
    (
        "c.tls_old_version",
        _fn("SSL_CTX *x = SSL_CTX_new(TLSv1_method());"),
        _fn("SSL_CTX *x = SSL_CTX_new(TLS_method());"),
    ),
    (
        "c.tls_old_version",
        _fn("SSL_CTX_set_min_proto_version(x, TLS1_1_VERSION);"),
        _fn("SSL_CTX_set_min_proto_version(x, TLS1_2_VERSION);"),
    ),
    (
        "c.weak_cipher",
        _fn("EVP_EncryptInit_ex(e, EVP_des_ede3_cbc(), NULL, k, iv);"),
        _fn("EVP_EncryptInit_ex(e, EVP_aes_256_gcm(), NULL, k, iv);"),
    ),
    (
        "c.weak_cipher",
        _fn("EVP_EncryptInit_ex(e, EVP_aes_128_ecb(), NULL, k, NULL);"),
        _fn("EVP_EncryptInit_ex(e, EVP_aes_128_cbc(), NULL, k, iv);"),
    ),
    ("c.weak_cipher", _fn("RC4_set_key(&rk, n, k);"), _fn("ChaCha20_ctr32(o, i, n, k, iv);")),
    ("c.weak_hash", _fn("MD5(data, n, out);"), _fn("SHA256(data, n, out);")),
    (
        "c.weak_hash",
        _fn("EVP_DigestInit_ex(m, EVP_sha1(), NULL);"),
        _fn("EVP_DigestInit_ex(m, EVP_sha256(), NULL);"),
    ),
    (
        "c.tls_verify_off",
        _fn("SSL_CTX_set_verify(x, SSL_VERIFY_NONE, NULL); SSL_connect(s);"),
        _fn("SSL_CTX_set_verify(x, SSL_VERIFY_PEER, NULL); SSL_connect(s);"),
    ),
    (
        "c.tls_verify_off",
        _fn("curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 0L);"),
        _fn("curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 1L);"),
    ),
    (
        "c.tls_verify_off",
        _fn("curl_easy_setopt(h, CURLOPT_SSL_VERIFYHOST, 0);"),
        _fn("curl_easy_setopt(h, CURLOPT_SSL_VERIFYHOST, 2L);"),
    ),
]


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize(("rule_id", "vulnerable", "twin"), CASES)
def test_rule_fires_on_vulnerable_line_and_not_on_twin(
    rule_id: str, vulnerable: str, twin: str, language: str
) -> None:
    assert _scan(vulnerable, language) == [(rule_id, 2)]
    assert _scan(twin, language) == []


def test_every_c_rule_has_cases_and_a_pinned_table_entry() -> None:
    ids = {rule.rule_id for rule in C_RULES}
    assert ids == {case[0] for case in CASES}
    expected = {
        "c.gets": ("CWE-242", Severity.CRITICAL),
        "c.strcpy_strcat": ("CWE-120", Severity.HIGH),
        "c.sprintf": ("CWE-120", Severity.HIGH),
        "c.scanf_unbounded": ("CWE-120", Severity.HIGH),
        "c.system_popen": ("CWE-78", Severity.HIGH),
        "c.printf_format_string": ("CWE-134", Severity.HIGH),
        "c.tmpnam_mktemp": ("CWE-377", Severity.LOW),
        "c.bind_all_interfaces": ("CWE-1327", Severity.INFO),
        "c.tls_old_version": ("CWE-326", Severity.MEDIUM),
        "c.weak_cipher": ("CWE-327", Severity.MEDIUM),
        "c.weak_hash": ("CWE-327", Severity.MEDIUM),
        "c.tls_verify_off": ("CWE-295", Severity.HIGH),
    }
    assert {i: (RULES[i].cwe, RULES[i].severity) for i in ids} == expected
    assert {rule.language for rule in C_RULES} == {"c", "cpp"}
    for i in ids:
        text = (RULES[i].plain + RULES[i].explanation + RULES[i].remediation).lower()
        assert "safe" not in text, i


CPP_ONLY = [
    (_fn("std::gets(buf);"), "c.gets"),
    (_fn("::system(c);"), "c.system_popen"),
    (_fn("std::system(cmd.c_str());"), "c.system_popen"),
    (_fn('std::sprintf(buf, "%d", n);'), "c.sprintf"),
    (_fn("::printf(msg.c_str());"), "c.printf_format_string"),
]


@pytest.mark.parametrize(("source", "rule_id"), CPP_ONLY)
def test_cpp_std_and_global_names_are_detected(source: str, rule_id: str) -> None:
    assert _scan(source, "cpp") == [(rule_id, 2)]


# Near misses that guard recall (both grammars).
DETECTED = [
    (_fn('strcpy(buf,\n  "a very long text");'), 2),  # every strcpy: the call's first line
    (_fn("// note\nsystem(c);"), 3),
    (_fn('printf(c ? "a" : "b");'), 2),  # anything but a written-out string
    (_fn("printf(/* why */ c);"), 2),  # comments are skipped
    (_fn('printf(gettext("hello"));'), 2),  # known: a translated format is a call
    (_fn('scanf("%ls", w);'), 2),
    (_fn('scanf("%%d %s", buf);'), 2),  # %% is a percent sign, then %s
    (_fn('sscanf(c, "%d" " %s", &n, buf);'), 2),  # joined literals are read together
    (_fn('fprintf(f, buf + 1, "x");'), 2),
    (_fn("#if 0\ngets(buf);\n#endif"), 3),  # known: every preprocessor branch is read
    (_fn("x = cond ? system(c) : 0;"), 2),
]


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize(("source", "line"), DETECTED)
def test_near_misses_are_detected(source: str, line: int, language: str) -> None:
    hits = _scan(source, language)
    assert len(hits) == 1 and hits[0][1] == line


# False-positive probes: same names, other shapes (both grammars).
NOT_FIRING = [
    _fn('printf("%" PRIu64 "\\n", n);'),  # a format macro between literals
    _fn('fprintf(f, "x=%" PRIu64, n);'),
    _fn('printf(PREFIX "%s\\n", c);'),
    _fn('printf(L"wide");'),
    _fn("system(NULL);"),  # asks whether a shell exists
    _fn("printf();"),
    _fn('scanf("%ms", &p);'),  # allocates
    _fn('scanf("%*s %d", &n);'),  # read and dropped
    _fn('scanf("%%s %d", &n);'),
    _fn('scanf("%d %c", &n, &ch);'),
    _fn("scanf(fmt, buf);"),  # not a written-out format: not checked by this rule
    _fn("s.system(c); ops->strcpy(a, b); t.gets(b);"),  # members, not the C functions
    _fn("my_strcpy(buf, c); xsprintf(buf, c); fgets_s(buf); mkstemps(c, 2);"),
    _fn('fprintf(f, "%s", c); syslog(LOG_ERR, "%m");'),
    _fn('popen(CMD "-l", "r");'),
    "char *gets(char *s);\nint system(const char *c);\n",  # declarations, not calls
    _fn("int INADDR_ANYTHING = 1;"),
    _fn("SSL_CTX_new(TLS_client_method()); SSL_CTX_set_min_proto_version(x, v);"),
    _fn("EVP_EncryptInit_ex(e, EVP_aes_256_cbc(), NULL, k, iv); my_DES_thing(); DESCRIBE(x);"),
    _fn("SHA1Update(c); md5sum(p); EVP_sha3_256();"),
    _fn("SSL_CTX_set_verify(x, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, cb);"),
    _fn("curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, verify);"),
    _fn("curl_easy_setopt(h, CURLOPT_TIMEOUT, 0L);"),
]


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize("source", NOT_FIRING)
def test_false_positive_probes_do_not_fire(source: str, language: str) -> None:
    assert _scan(source, language) == []


def test_other_namespaces_do_not_fire_in_cpp() -> None:
    assert _scan(_fn("foo::system(c); app::gets(buf); obj.printf(c);"), "cpp") == []


# Documented limits: these are NOT detected (the module docstring and did-not-check list say
# so). If one starts firing, update the wording.
NOT_DETECTED = [
    "#define COPY strcpy\n" + _fn("COPY(buf, c);"),  # macros are not expanded
    _fn("(gets)(buf);"),
    _fn("int (*run)(const char *) = system;\nrun(c);"),
    _fn('scanf("%\\x73", buf);'),  # escapes are not decoded
    _fn("vprintf(c, ap); snprintf(buf, 9, c); dprintf(1, c); wprintf(c);"),  # not listed
    _fn('wscanf(L"%ls", w); vsscanf(c, "%s", ap);'),
    _fn('char fmt[] = "%s";\nscanf(fmt, buf);'),
    _fn('execl("/bin/sh", "sh", "-c", c, (char *)0);'),
]
CPP_NOT_DETECTED = _fn('sscanf(c, "%" SCNd64 " %s", &n, buf);')  # an ERROR node in C++


def test_cpp_scanf_format_with_a_macro_is_not_checked() -> None:
    assert _scan(CPP_NOT_DETECTED, "cpp") == []
    assert _scan(CPP_NOT_DETECTED, "c") == [("c.scanf_unbounded", 2)]


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize("source", NOT_DETECTED)
def test_documented_limits_are_not_detected(source: str, language: str) -> None:
    assert _scan(source, language) == []


def test_one_hit_per_rule_per_line_and_lines_in_order() -> None:
    source = _fn("gets(a); gets(b);\nsystem(c);\nstrcpy(a, b); sprintf(a, b);")
    assert _scan(source) == [
        ("c.gets", 2),
        ("c.system_popen", 3),
        ("c.strcpy_strcat", 4),
        ("c.sprintf", 4),
    ]


def test_many_matches_capped_at_20_per_rule_per_file_and_counted() -> None:
    budget = Budget(60)
    hits = _scan(_fn("gets(buf);\n" * 10_000), "c", budget)
    assert hits == [("c.gets", n) for n in range(2, 22)]
    assert budget.skipped == {"rule_cap": 9_980}


def test_no_full_secret_in_a_snippet() -> None:
    data = _fn("system(\"curl -H 'AKIAABCDEFGHIJKLMNOP' \" + c);").encode()
    (hit,) = scan("c", _tree("c", data), data, Budget(60))
    assert "AKIA" not in hit.snippet and hit.snippet.startswith("(line not shown")


def test_syntax_error_file_still_scanned() -> None:
    assert _scan("void m( {\ngets(buf);\n") == [("c.gets", 2)]


def _bounded(source: str, language: str = "c") -> tuple[list[tuple[str, int]], Budget, float]:
    budget = Budget(60)
    t0 = time.perf_counter()
    hits = _scan(source, language, budget)
    return hits, budget, time.perf_counter() - t0


@pytest.mark.parametrize("language", LANGUAGES)
def test_comments_before_the_format_are_walked_once(language: str) -> None:
    # The argument is found with one cursor walk (next_named_sibling from each comment walks
    # the list again: quadratic).
    comments = "/**/ " * 50_000
    source = _fn(f"fprintf(f, {comments}c);\nprintf({comments}c);")
    hits, budget, seconds = _bounded(source, language)
    assert hits == [("c.printf_format_string", 2), ("c.printf_format_string", 3)]
    assert budget.skipped == {} and seconds < 2


@pytest.mark.parametrize("language", LANGUAGES)
def test_many_arguments_and_a_long_format_are_one_match(language: str) -> None:
    args = "a, " * 100_000
    fmt = "%d " * 100_000
    source = _fn(f'sscanf(c, "{fmt}%s", {args}buf);\nsystem(c, {args}a);')
    hits, budget, seconds = _bounded(source, language)
    assert hits == [("c.scanf_unbounded", 2), ("c.system_popen", 3)]
    assert budget.skipped == {} and seconds < 2


def test_code_nested_past_the_query_depth_is_counted() -> None:
    n = 70_000
    source = _fn("gets(a);\nx = " + "(" * n + "gets(b)" + ")" * n + ";")
    hits, budget, seconds = _bounded(source)
    assert hits == [("c.gets", 2)] and budget.skipped == {"too_deep": 1} and seconds < 5


def _zip(files: dict[str, bytes]) -> AnalysisInput:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return AnalysisInput(InputType.REPOSITORY, "repo.zip", buf.getvalue(), ())


def _found(repo: dict[str, bytes]) -> list[tuple[str | None, str | None, int | None]]:
    findings = CodebaseEngine().analyze(_zip(repo)).findings
    assert all(f.confidence is None for f in findings)
    return sorted((f.rule_id, f.file_path, f.line_start) for f in findings if f.line_start)


def test_engine_runs_c_rules_on_c_and_cpp_files() -> None:
    vulnerable = _fn("gets(buf);").encode()
    repo = {n: vulnerable for n in ("a.c", "b.cpp", "c.cc", "d.cxx", "e.hpp", "f.go", "g.txt")}
    assert _found(repo) == [("c.gets", n, 2) for n in ("a.c", "b.cpp", "c.cc", "d.cxx", "e.hpp")]


def test_header_is_cpp_only_next_to_a_cpp_file() -> None:
    # The C++ grammar reads `app::system` as another namespace's function (not reported); the C
    # grammar's error recovery reads `system(c)` as a call (reported).
    header = b"namespace n {\ninline void run(const char *c) { app::system(c); }\n}\n"
    repo = {
        "cpp/x.h": header,
        "cpp/other.cc": b"int a;\n",
        "c/x.h": header,
        "c/x.c": b"int a;\n",
        "lone/x.h": header,
        "cxx/x.h": header,
        "cxx/x.cxx": b"int a;\n",  # not one of .cpp, .cc and .hpp
        "cpp/sub/y.h": header,  # a sibling means the same folder
    }
    c_headers = ("c/x.h", "cpp/sub/y.h", "cxx/x.h", "lone/x.h")
    assert _found(repo) == [("c.system_popen", n, 2) for n in c_headers]
    inventory = CodebaseEngine().analyze(_zip(repo)).findings
    counts = next(f.evidence for f in inventory if f.rule_id == "code.inventory")
    assert "source:c 5" in counts and "source:cpp 3" in counts


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize(
    "client", ("SSL_connect(s);", "m = TLS_client_method();", "SSL_set_connect_state(s);")
)
def test_verify_none_fires_only_in_a_file_that_connects_as_a_client(
    client: str, language: str
) -> None:
    off = "SSL_CTX_set_verify(x, SSL_VERIFY_NONE, NULL);"
    assert _scan(_fn(off + " " + client), language) == [("c.tls_verify_off", 2)]
    # SSL_VERIFY_NONE is the usual setting on a TLS server: a server-only file gives nothing.
    server = _fn(off + " m = TLS_server_method(); SSL_accept(s);")
    assert _scan(server, language) == []
