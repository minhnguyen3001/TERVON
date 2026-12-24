"""Go pattern rules: each vulnerable snippet fires on its line, its safe-shaped twin does not,
and the near misses below pin what is (and is not) detected. All code here is synthetic and is
only parsed, never run."""

import io
import re
import time
import zipfile

import pytest
import tree_sitter

from tervon.engines.base import AnalysisInput, Severity
from tervon.engines.codebase import CodebaseEngine
from tervon.engines.codebase.budget import Budget
from tervon.engines.codebase.lang_go import RULES as GO_RULES
from tervon.engines.codebase.lang_go import scan
from tervon.engines.codebase.parsers import parse_bounded
from tervon.engines.codebase.rules import RULES
from tervon.intake.types import InputType

IMPORTS = ("os/exec", "fmt", "crypto/md5", "crypto/sha1", "unsafe", "crypto/tls")


def _tree(data: bytes) -> tree_sitter.Tree:
    tree = parse_bounded("go", data, 3.0, lambda: False)  # as the engine parses
    assert tree is not None
    return tree


def _scan(source: str, budget: Budget | None = None) -> list[tuple[str, int]]:
    data = source.encode()
    hits = scan(_tree(data), data, budget or Budget(60))
    return [(h.rule_id, h.line) for h in hits]


def _go(body: str, imports: tuple[str, ...] = IMPORTS) -> str:
    """A file whose imports are on line 1; `body` (one or more lines) starts on line 3."""
    specs = "; ".join(i if " " in i or "`" in i else f'"{i}"' for i in imports)
    return f"package m; import ({specs})\nfunc f(db *sql.DB, c string) {{\n{body}\n}}\n"


# (rule id, vulnerable code, its safe-shaped twin); the vulnerable line is line 3.
CASES = [
    (
        "go.exec_command_shell",
        _go('exec.Command("sh", "-c", c)'),
        _go('exec.Command("sh", "-c", "ls -l")'),
    ),
    (
        "go.exec_command_shell",
        _go('exec.CommandContext(ctx, "bash", "-c", c)'),
        _go('exec.CommandContext(ctx, "ls", "-l", c)'),
    ),
    (
        "go.exec_command_shell",
        _go('exec.Command("/bin/sh", "-c", "ls " + c)'),
        _go('exec.Command("/bin/sh", "-c", "ls " + `-l`)'),
    ),
    (
        "go.exec_command_shell",
        _go('exec.Command("/bin/bash", "-c", fmt.Sprintf("ls %s", c))'),
        _go('exec.Command("ls", c)'),
    ),
    (
        "go.sql_concat",
        _go('rows, err := db.Query("SELECT * FROM t WHERE id = " + c)'),
        _go('rows, err := db.Query("SELECT * FROM t WHERE id = ?", c)'),
    ),
    (
        "go.sql_concat",
        _go('db.Exec(fmt.Sprintf("DELETE FROM t WHERE id = %s", c))'),
        _go('db.Exec("DELETE FROM t WHERE id = $1", c)'),
    ),
    (
        "go.sql_concat",
        _go('row := tx.QueryRowContext(ctx, "SELECT a FROM t WHERE b = " + c)'),
        _go('row := tx.QueryRowContext(ctx, "SELECT a FROM t WHERE b = ?", c)'),
    ),
    (
        "go.sql_concat",
        _go('db.ExecContext(ctx, fmt.Sprintf("DELETE FROM t LIMIT %d", n))'),
        _go('db.ExecContext(ctx, fmt.Sprintf("DELETE FROM t LIMIT %d", 5))'),
    ),
    (
        "go.sql_concat",
        _go('db.QueryRow("SELECT " + c)'),
        _go('db.QueryRow("SELECT " + "1")'),
    ),
    (
        "go.sql_concat",
        _go('db.QueryContext(ctx, "SELECT " + c)'),
        _go('db.QueryContext(ctx, "SELECT 1")'),
    ),
    (
        "go.tls_insecure_skip_verify",
        _go("cfg := &tls.Config{InsecureSkipVerify: true}"),
        _go("cfg := &tls.Config{InsecureSkipVerify: false}"),
    ),
    (
        "go.tls_insecure_skip_verify",
        _go("cfg.InsecureSkipVerify = true"),
        _go("cfg.InsecureSkipVerify = false"),
    ),
    ("go.weak_hash", _go("h := md5.New()"), _go("h := sha256.New()")),
    ("go.weak_hash", _go("s := sha1.Sum(b)"), _go("s := sha256.Sum256(b)")),
    ("go.weak_hash", _go("s := md5.Sum(b)"), _go("n := md5.Size")),
    ("go.weak_hash", _go("h := sha1.New()"), _go('e := errors.New("x")')),
    ("go.unsafe_pointer", _go("p := unsafe.Pointer(&a)"), _go("n := unsafe.Sizeof(a)")),
    ("go.unsafe_pointer", _go("var q unsafe.Pointer"), _go("var q uintptr")),
    (
        "go.bind_all_interfaces",
        _go('err := http.ListenAndServe("0.0.0.0:8080", nil)'),
        _go('err := http.ListenAndServe("127.0.0.1:8080", nil)'),
    ),
    (
        "go.bind_all_interfaces",
        _go('ln, err := net.Listen("tcp", "[::]:9000")'),
        _go('ln, err := net.Listen("tcp", ":9000")'),  # also every interface: not written out
    ),
    (
        "go.bind_all_interfaces",
        _go('srv := &http.Server{Addr: "0.0.0.0:443"}'),
        _go("srv := &http.Server{Addr: addr}"),
    ),
    (
        "go.cors_any_origin_credentials",
        _go('h := cors.New(cors.Options{AllowedOrigins: []string{"*"}, AllowCredentials: true})'),
        _go(
            'h := cors.New(cors.Options{AllowedOrigins: []string{"https://a.example"}, '
            "AllowCredentials: true})"
        ),
    ),
    (
        "go.cors_any_origin_credentials",
        _go("r.Use(cors.New(cors.Config{AllowAllOrigins: true, AllowCredentials: true}))"),
        _go("r.Use(cors.New(cors.Config{AllowAllOrigins: false, AllowCredentials: true}))"),
    ),
    (
        "go.cors_any_origin",
        _go('h := cors.New(cors.Options{AllowedOrigins: []string{"*"}})'),
        _go("h := cors.New(cors.Options{AllowedOrigins: origins})"),
    ),
    (
        "go.cors_any_origin",
        _go('w.Header().Set("Access-Control-Allow-Origin", "*")'),
        _go('w.Header().Set("Access-Control-Allow-Origin", origin)'),
    ),
    (
        "go.tls_old_version",
        _go("cfg := &tls.Config{MinVersion: tls.VersionTLS10}"),
        _go("cfg := &tls.Config{MinVersion: tls.VersionTLS12}"),
    ),
    (
        "go.tls_old_version",
        _go("cfg.MinVersion = tls.VersionTLS11"),
        _go("cfg.MaxVersion = tls.VersionTLS13"),
    ),
    (
        "go.weak_cipher",
        _go("b, err := des.NewTripleDESCipher(key)", ("crypto/des",)),
        _go("b, err := aes.NewCipher(key)", ("crypto/aes",)),
    ),
    (
        "go.weak_cipher",
        _go("c, err := rc4.NewCipher(key)", ("crypto/rc4",)),
        _go("c, err := rc4.NewCipher(key)", ('rc4 "example.com/fake/rc4"',)),
    ),
    (
        "go.cookie_insecure",
        _go('http.SetCookie(w, &http.Cookie{Name: "sid", Value: v, Secure: false})'),
        _go('http.SetCookie(w, &http.Cookie{Name: "sid", Value: v, Secure: true})'),
    ),
    (
        "go.cookie_insecure",
        _go('c := http.Cookie{Name: "sid", HttpOnly: false}'),
        _go('c := http.Cookie{Name: "sid", HttpOnly: true}'),
    ),
    (
        "go.jwt_no_verify",
        _go("t := jwt.NewWithClaims(jwt.SigningMethodNone, claims)"),
        _go("t := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)"),
    ),
    (
        "go.jwt_no_verify",
        _go("s, err := t.SignedString(jwt.UnsafeAllowNoneSignatureType)"),
        _go("s, err := t.SignedString(key)"),
    ),
]


@pytest.mark.parametrize(("rule_id", "vulnerable", "twin"), CASES)
def test_rule_fires_on_vulnerable_line_and_not_on_twin(
    rule_id: str, vulnerable: str, twin: str
) -> None:
    assert not _tree(vulnerable.encode()).root_node.has_error
    assert _scan(vulnerable) == [(rule_id, 3)]
    assert _scan(twin) == []


RAND = "go.math_rand_secret"
RAND_CASES = [
    (_go("x := rand.Intn(9)", ("crypto/rand", "math/rand")), [(RAND, 1)]),
    (_go("x := rand.IntN(9)", ("math/rand/v2", "crypto/sha256")), [(RAND, 1)]),
    (_go("x := mrand.Intn(9)", ('mrand "math/rand"', 'crand "crypto/rand"')), [(RAND, 1)]),
    (_go("x := rand.Intn(9)", ("math/rand",)), []),  # no crypto/ package imported
    (_go("// crypto/rand\nx := rand.Intn(9)", ("math/rand", "fmt")), []),  # only a comment
    (_go("x := rand.Read(b)", ("crypto/rand",)), []),
    (_go("", ("golang.org/x/crypto/ssh", "math/rand")), []),  # not a crypto/ package
]


@pytest.mark.parametrize(("source", "expected"), RAND_CASES)
def test_math_rand_is_reported_on_its_import_line_next_to_crypto(
    source: str, expected: list[tuple[str, int]]
) -> None:
    assert _scan(source) == expected


def test_math_rand_is_reported_once_per_file() -> None:
    source = 'package m\nimport (\n\t"crypto/aes"\n\t"math/rand"\n)\nimport r2 "math/rand/v2"\n'
    assert _scan(source) == [(RAND, 4)]


def test_every_go_rule_has_cases_and_a_pinned_table_entry() -> None:
    ids = {rule.rule_id for rule in GO_RULES}
    assert ids == {case[0] for case in CASES} | {RAND}
    expected = {
        "go.exec_command_shell": ("CWE-78", Severity.HIGH),
        "go.sql_concat": ("CWE-89", Severity.HIGH),
        "go.tls_insecure_skip_verify": ("CWE-295", Severity.HIGH),
        "go.weak_hash": ("CWE-327", Severity.MEDIUM),
        "go.math_rand_secret": ("CWE-338", Severity.MEDIUM),
        "go.unsafe_pointer": ("CWE-119", Severity.LOW),
        "go.bind_all_interfaces": ("CWE-1327", Severity.INFO),
        "go.cors_any_origin_credentials": ("CWE-942", Severity.HIGH),
        "go.cors_any_origin": ("CWE-942", Severity.LOW),
        "go.tls_old_version": ("CWE-326", Severity.MEDIUM),
        "go.weak_cipher": ("CWE-327", Severity.MEDIUM),
        "go.cookie_insecure": ("CWE-614", Severity.MEDIUM),
        "go.jwt_no_verify": ("CWE-347", Severity.HIGH),
    }
    assert {i: (RULES[i].cwe, RULES[i].severity) for i in ids} == expected
    assert {rule.language for rule in GO_RULES} == {"go"}
    for i in ids:
        text = (RULES[i].plain + RULES[i].explanation + RULES[i].remediation).lower()
        assert not re.search(r"\bsafe\b", text), i  # unsafe.Pointer is the rule's subject


# Import aliases are resolved: the package-qualified rules match through the local name.
ALIASED = [
    (_go('x.Command("sh", "-c", c)', ('x "os/exec"',)), "go.exec_command_shell"),
    (_go("h.New()", ('h "crypto/md5"',)), "go.weak_hash"),
    (_go("s := h.Sum(b)", ('h "crypto/sha1"',)), "go.weak_hash"),
    (_go("p := u.Pointer(&a)", ('u "unsafe"',)), "go.unsafe_pointer"),
    (_go("var q u.Pointer", ('u "unsafe"',)), "go.unsafe_pointer"),
    (_go('db.Query(f.Sprintf("x %s", c))', ('f "fmt"',)), "go.sql_concat"),
    (_go('exec.Command("sh", "-c", c)', ("`os/exec`",)), "go.exec_command_shell"),  # raw path
]


@pytest.mark.parametrize(("source", "rule_id"), ALIASED)
def test_import_aliases_are_resolved(source: str, rule_id: str) -> None:
    assert _scan(source) == [(rule_id, 3)]


# Near misses that guard recall.
DETECTED = [
    (_go('exec.Command(\n"sh", "-c",\nc)'), 3),  # the call's first line
    (_go('exec.Command("sh", /* why */ "-c", c)'), 3),  # comments are skipped
    (_go('exec.Command("sh", "-c", args...)'), 3),
    (_go("exec.Command(`bash`, `-c`, c)"), 3),  # raw strings
    (_go('cache.Exec("x" + c)'), 3),  # known: any receiver counts
    (_go('db.Query("SELECT " + c /* why */, x)'), 3),
    (_go('db.Query(fmt.Sprintf("SELECT %s", "a", c))'), 3),
    (_go("t := tls.Config{MinVersion: 1, InsecureSkipVerify: true}"), 3),
    (_go("s := Server{InsecureSkipVerify: true}"), 3),  # known: any composite literal counts
    (_go("p := (*int)(unsafe.Pointer(&a))"), 3),
    (_go("m := map[string]unsafe.Pointer{}"), 3),
]


@pytest.mark.parametrize(("source", "line"), DETECTED)
def test_near_misses_are_detected(source: str, line: int) -> None:
    hits = _scan(source)
    assert len(hits) == 1 and hits[0][1] == line, hits


# False-positive probes: same names, other shapes.
NOT_FIRING = [
    _go('exec.Command("sh", "-x", c)'),
    _go('exec.Command("sh", c)'),
    _go('exec.Command("sh", "-c")'),
    _go('exec.Command("sh", "-c", "ls " + "-l" + `-a`)'),
    _go('exec.CommandContext("sh", "-c", c)'),  # the shell is the second argument here
    _go('exec.Command("sh", "-c", c)', ("example.com/exec",)),  # another package named exec
    _go('exec.Command("sh", "-c", c)', ("fmt",)),  # exec not imported
    _go("db.Query(q)"),  # built on an earlier line: not followed
    _go('db.Query("a" + "b")'),
    _go('db.Query(fmt.Sprintf("SELECT %d", 1))'),
    _go('db.QueryContext("SELECT " + c, x)'),  # the query is the second argument here
    _go('Query("SELECT " + c)'),  # not a method call
    _go('db.Prepare("SELECT " + c)'),  # not listed
    _go("ok := cfg.InsecureSkipVerify"),
    _go("cfg.Other = true"),
    _go("e := errors.New(c); n := md5.Size; s := sha256.Sum256(b)"),
    _go("h := md5.New()", ("example.com/md5",)),
    _go("n := unsafe.Sizeof(x); m := unsafe.Alignof(x)"),
    _go("var p atomic.Pointer[int]", ("sync/atomic",)),
    _go("p := x.unsafe.Pointer"),
]


@pytest.mark.parametrize("source", NOT_FIRING)
def test_false_positive_probes_do_not_fire(source: str) -> None:
    assert _scan(source) == []


# Documented limits: these are NOT detected (the module docstring and rule text say so). If one
# starts firing, update the wording.
NOT_DETECTED = [
    _go('Command("sh", "-c", c)', ('. "os/exec"',)),  # dot imports are not resolved
    _go('exec.Command("zsh", "-c", c)'),  # only sh, bash, /bin/sh and /bin/bash
    _go('exec.Command("\\x73h", "-c", c)'),  # escapes are not decoded
    _go('cmd := "sh"\nexec.Command(cmd, "-c", c)'),
    _go('q := "SELECT " + c\ndb.Query(q)'),
    _go("cfg.InsecureSkipVerify, ok = true, false"),  # more than one assignment
    _go("cfg := tls.Config{InsecureSkipVerify: skip}"),
    _go("m := hmac.New(sha1.New, k)"),  # a function value, not a call
    _go("h := crypto.MD5.New()", ("crypto",)),
]


@pytest.mark.parametrize("source", NOT_DETECTED)
def test_documented_limits_are_not_detected(source: str) -> None:
    assert _scan(source) == []


def test_one_hit_per_rule_per_line_and_lines_in_order() -> None:
    source = _go('a := md5.New(); b := sha1.New()\nunsafe.Pointer(p)\ndb.Exec("x" + c)')
    assert _scan(source) == [("go.weak_hash", 3), ("go.unsafe_pointer", 4), ("go.sql_concat", 5)]


def test_many_matches_capped_at_20_per_rule_per_file_and_counted() -> None:
    budget = Budget(60)
    hits = _scan(_go("unsafe.Pointer(p)\n" * 10_000), budget)
    assert hits == [("go.unsafe_pointer", n) for n in range(3, 23)]
    assert budget.skipped == {"rule_cap": 9_980}


def test_other_new_calls_count_against_the_examined_cap() -> None:
    # Known limit: the query matches every x.New and x.Sum; past 1,000 examined in one file,
    # the rest are counted as rule_cap, never examined.
    budget = Budget(60)
    hits = _scan(_go('errors.New("x")\n' * 1_000 + "h := md5.New()"), budget)
    assert hits == [] and budget.skipped == {"rule_cap": 1}


def test_no_full_secret_in_a_snippet() -> None:
    data = _go('exec.Command("sh", "-c", "curl -H \'AKIAABCDEFGHIJKLMNOP\' " + c)').encode()
    (hit,) = scan(_tree(data), data, Budget(60))
    assert "AKIA" not in hit.snippet and hit.snippet.startswith("(line not shown")


def test_syntax_error_file_still_scanned() -> None:
    assert _scan(_go("x := (\nh := md5.New()")) == [("go.weak_hash", 4)]


def _bounded(source: str) -> tuple[list[tuple[str, int]], Budget, float]:
    budget = Budget(60)
    t0 = time.perf_counter()
    hits = _scan(source, budget)
    return hits, budget, time.perf_counter() - t0


def test_comments_before_the_arguments_are_walked_once() -> None:
    comments = "/**/ " * 50_000
    source = _go(f'exec.Command({comments}"sh", "-c", c)\ndb.QueryContext({comments}ctx, "a" + c)')
    hits, budget, seconds = _bounded(source)
    assert hits == [("go.exec_command_shell", 3), ("go.sql_concat", 4)]
    assert budget.skipped == {} and seconds < 2


def test_many_arguments_and_long_literal_chains_are_one_match() -> None:
    args = "a, " * 100_000
    chain = '"a" + ' * 100_000
    source = _go(
        f'exec.Command("sh", "-c", c, {args}a)\n'
        f'db.Query(fmt.Sprintf("x", {chain}"a", c))\n'
        f'exec.Command("sh", "-c", {chain}"a")'
    )
    hits, budget, seconds = _bounded(source)
    assert hits == [("go.exec_command_shell", 3), ("go.sql_concat", 4)]
    assert budget.skipped == {"too_deep": 1} and seconds < 5  # the chains nest 100,000 deep


def test_many_imports_are_read_up_to_the_cap_and_counted() -> None:
    # A list of 100,000 imports is captured whole and read in Python up to 2,000 specs; the
    # rest are counted as import_cap (so a crypto/ import past the cap is not seen).
    many = "; ".join(f'"p/x{i}"' for i in range(100_000))
    source = f'package m\nimport ("math/rand"; {many}; "crypto/rand")\nfunc f() {{ md5.New() }}\n'
    hits, budget, seconds = _bounded(source)
    assert hits == [] and budget.skipped == {"import_cap": 98_002} and seconds < 5
    singles = "".join(f'import "p/x{i}"\n' for i in range(100_000))
    source = f'package m\nimport "math/rand"\n{singles}import "crypto/rand"\n'
    hits, budget, seconds = _bounded(source)
    assert hits == [] and budget.skipped == {"import_cap": 98_002} and seconds < 5


def test_import_path_over_200_bytes_is_counted_not_resolved() -> None:
    long = "x/" + "a" * 199  # 201 bytes: never resolved, counted as one import entry
    budget = Budget(60)
    source = _go('e := exec.Command("sh", "-c", c)', (f'exec "{long}"',))
    assert _scan(source, budget) == []
    assert budget.skipped == {"import_cap": 1}
    budget = Budget(60)
    assert _scan(_go("x := 1", ("os/exec", "a/" + "b" * 198)), budget) == []  # 200 bytes: read
    assert budget.skipped == {}


def test_code_nested_past_the_query_depth_is_counted() -> None:
    n = 70_000
    source = _go("unsafe.Pointer(a)\nx = " + "(" * n + "unsafe.Pointer(b)" + ")" * n)
    hits, budget, seconds = _bounded(source)
    assert hits == [("go.unsafe_pointer", 3)] and budget.skipped == {"too_deep": 1}
    assert seconds < 5


def _zip(files: dict[str, bytes]) -> AnalysisInput:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return AnalysisInput(InputType.REPOSITORY, "repo.zip", buf.getvalue(), ())


def test_engine_runs_go_rules_on_go_files() -> None:
    vulnerable = _go("h := md5.New()").encode()
    repo = {n: vulnerable for n in ("a.go", "cmd/b_test.go", "c.c", "d.txt")}
    findings = CodebaseEngine().analyze(_zip(repo)).findings
    assert all(f.confidence is None for f in findings)
    found = sorted((f.rule_id, f.file_path, f.line_start) for f in findings if f.line_start)
    assert found == [("go.weak_hash", "a.go", 3), ("go.weak_hash", "cmd/b_test.go", 3)]


NETWORK_NOT_FIRING = [
    _go('conn, err := net.Dial("tcp", "0.0.0.0:80")'),  # dial, not listen
    _go('x := "0.0.0.0:80"'),
    _go('h := cors.New(cors.Options{AllowedHeaders: []string{"*"}, AllowCredentials: true})'),
    _go('h := other.Options{AllowedOrigins: []string{"*"}}'),
    _go('w.Header().Set("Content-Type", "*")'),
    _go("v := tls.VersionTLS10"),  # not a minimum
    _go("cfg := &tls.Config{MaxVersion: tls.VersionTLS11}"),
    _go('c := http.Cookie{Name: "sid", Secure: secure}'),
    _go("o := sessions.Options{Secure: false}"),  # not an http.Cookie: not reported
    _go("m := jwt.SigningMethodRS256"),
]


@pytest.mark.parametrize("source", NETWORK_NOT_FIRING)
def test_network_probes_do_not_fire(source: str) -> None:
    assert _scan(source) == []


def test_cors_with_credentials_is_one_high_finding_not_two() -> None:
    source = _go('h := cors.Options{AllowCredentials: true, AllowedOrigins: []string{"x", "*"}}')
    assert _scan(source) == [("go.cors_any_origin_credentials", 3)]


def test_cors_literal_with_many_entries_is_read_once_and_capped() -> None:
    budget = Budget(60)
    many = '"a", ' * 5_000
    source = _go(f'h := cors.Options{{AllowedOrigins: []string{{{many}"*"}}}}')
    t0 = time.perf_counter()
    assert _scan(source, budget) == []  # the origin is past the items read
    assert time.perf_counter() - t0 < 5 and budget.skipped == {"rule_cap": 1}


def test_lowercase_cors_header_fires_in_a_file_without_the_word_cors() -> None:
    source = _go('w.Header().Set("access-control-allow-origin", "*")')
    assert _scan(source) == [("go.cors_any_origin", 3)]
