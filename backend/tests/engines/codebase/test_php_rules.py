"""PHP pattern rules: each vulnerable snippet fires on its line, its safe-shaped twin does not,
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
from tervon.engines.codebase.lang_php import RULES as PHP_RULES
from tervon.engines.codebase.lang_php import scan
from tervon.engines.codebase.parsers import parse_bounded
from tervon.engines.codebase.rules import RULES
from tervon.intake.types import InputType


def _tree(data: bytes) -> tree_sitter.Tree:
    tree = parse_bounded("php", data, 3.0, lambda: False)  # as the engine parses
    assert tree is not None
    return tree


def _scan(source: str, budget: Budget | None = None) -> list[tuple[str, int]]:
    data = source.encode()
    hits = scan(_tree(data), data, budget or Budget(60))
    return [(h.rule_id, h.line) for h in hits]


def _php(body: str) -> str:
    """A file whose `body` (one or more lines) starts on line 3, inside a function."""
    return f"<?php\nfunction handle($db, $ch, $x) {{\n{body}\n}}\n"


# (rule id, vulnerable code, its safe-shaped twin); the vulnerable line is line 3.
CASES = [
    ("php.eval", _php("eval($code);"), _php("eval('return 1;');")),
    ("php.eval", _php('eval("return $x;");'), _php("evaluate($code);")),
    ("php.eval", _php("eval(base64_decode($p));"), _php("eval('return ' . PHP_INT_MAX . ';');")),
    ("php.shell_exec", _php('exec("ls " . $x);'), _php("exec('ls -l');")),
    ("php.shell_exec", _php("system($cmd);"), _php("system('uptime');")),
    ("php.shell_exec", _php('$o = shell_exec("ping -c 1 $host");'), _php("$o = shell_exec('id');")),
    ("php.shell_exec", _php("passthru($c, $r);"), _php("passthru('ls', $r);")),
    ("php.shell_exec", _php("$p = popen($c, 'r');"), _php("$p = popen('ls', 'r');")),
    (
        "php.shell_exec",
        _php("$p = proc_open('ls ' . $d, $spec, $pipes);"),
        _php("$p = proc_open(['ls', $d], $spec, $pipes);"),  # an array runs no shell
    ),
    ("php.shell_exec", _php("$o = `ls $dir`;"), _php("$o = `ls -l`;")),
    ("php.shell_exec", _php("\\exec($c);"), _php("\\App\\exec($c);")),  # another namespace
    ("php.unserialize", _php("$o = unserialize($_COOKIE['c']);"), _php("$o = json_decode($c);")),
    (
        "php.unserialize",
        _php("$o = unserialize($data, ['allowed_classes' => true]);"),
        _php("$o = unserialize($data, ['allowed_classes' => false]);"),
    ),
    ("php.include_variable", _php("include $page;"), _php("include 'header.php';")),
    (
        "php.include_variable",
        _php("require_once($_GET['m'] . '.php');"),
        _php("require_once __DIR__ . '/../vendor/autoload.php';"),
    ),
    (
        "php.include_variable",
        _php('include_once "pages/$name.php";'),
        _php("include_once dirname(__FILE__) . '/a.php';"),
    ),
    ("php.include_variable", _php("require $this->path;"), _php("require APP_ROOT . '/c.php';")),
    (
        "php.sql_concat",
        _php("$r = mysqli_query($db, 'SELECT * FROM t WHERE id = ' . $id);"),
        _php("$r = mysqli_query($db, 'SELECT * FROM t WHERE id = 1');"),
    ),
    (
        "php.sql_concat",
        _php("$r = $db->query(\"SELECT * FROM t WHERE name = '$name'\");"),
        _php("$s = $db->prepare('SELECT * FROM t WHERE name = ?');"),
    ),
    (
        "php.sql_concat",
        _php("$db->exec('DELETE FROM t WHERE id = ' . $_GET['id']);"),
        _php("$db->exec('DELETE FROM t WHERE id = ' . MAX_ID);"),
    ),
    (
        "php.sql_concat",
        _php('$r = pg_query($conn, "SELECT * FROM t WHERE a = {$a}");'),
        _php("$r = pg_query_params($conn, 'SELECT * FROM t WHERE a = $1', [$a]);"),
    ),
    (
        "php.sql_concat",
        _php('$r = mysql_query("SELECT " . $col);'),
        _php("$r = mysql_query($sql);"),  # built earlier: not followed
    ),
    ("php.weak_hash", _php("$h = md5($password);"), _php("$h = md5($file);")),
    (
        "php.weak_hash",
        _php("$h = sha1($salt . $_POST['pass']);"),
        _php("$h = password_hash($_POST['pass'], PASSWORD_DEFAULT);"),
    ),
    (
        "php.weak_hash",
        _php("$h = hash('md5', $user->passwd);"),
        _php("$h = hash('sha256', $user->passwd);"),
    ),
    (
        "php.tls_verify_off",
        _php("curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);"),
        _php("curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);"),
    ),
    (
        "php.tls_verify_off",
        _php("curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);"),
        _php("curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);"),
    ),
    (
        "php.tls_verify_off",
        _php("curl_setopt_array($ch, [CURLOPT_URL => $u, CURLOPT_SSL_VERIFYPEER => FALSE]);"),
        _php("curl_setopt_array($ch, [CURLOPT_URL => $u, CURLOPT_SSL_VERIFYPEER => TRUE]);"),
    ),
    (
        "php.tls_verify_off",
        _php("$c = stream_context_create(['ssl' => ['verify_peer' => false]]);"),
        _php("$c = stream_context_create(['ssl' => ['verify_peer' => true]]);"),
    ),
    (
        "php.tls_verify_off",
        _php("$r = $client->get($u, ['verify' => false]);"),
        _php("$r = $client->get($u, ['verify' => '/etc/ssl/ca.pem']);"),
    ),
    (
        "php.insecure_random",
        _php("$token = md5(uniqid(mt_rand(), true));"),
        _php("$token = bin2hex(random_bytes(32));"),
    ),
    (
        "php.insecure_random",
        _php("$_SESSION['csrf_token'] = rand();"),
        _php("$_SESSION['page'] = rand(1, 6);"),
    ),
    (
        "php.cors_any_origin",
        _php("header('Access-Control-Allow-Origin: *');"),
        _php("header('Access-Control-Allow-Origin: https://a.example');"),
    ),
    (
        "php.cors_any_origin",
        _php("$response->headers->set('Access-Control-Allow-Origin', '*');"),
        _php("$response->headers->set('Access-Control-Allow-Origin', $origin);"),
    ),
    (
        "php.cors_any_origin",
        _php("return $res->withHeader('access-control-allow-origin', '*');"),
        _php("return $res->withHeader('Content-Type', '*');"),
    ),
    (
        "php.cors_any_origin_credentials",
        _php(
            "header('Access-Control-Allow-Origin: *');\n"
            "header('Access-Control-Allow-Credentials: true');"
        ),
        _php(
            "header('Access-Control-Allow-Origin: https://a.example');\n"
            "header('Access-Control-Allow-Credentials: true');"
        ),
    ),
    (
        "php.tls_old_version",
        _php("curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1);"),
        _php("curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);"),
    ),
    (
        "php.tls_old_version",
        _php("curl_setopt($ch, CURLOPT_SSLVERSION, 3);"),
        _php("curl_setopt($ch, CURLOPT_SSLVERSION, 6);"),
    ),
    (
        "php.tls_old_version",
        _php("$o = ['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT]];"),
        _php("$o = ['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT]];"),
    ),
    (
        "php.cookie_insecure",
        _php("setcookie('sid', $v, ['expires' => 0, 'secure' => false]);"),
        _php("setcookie('sid', $v, ['expires' => 0, 'secure' => true, 'httponly' => true]);"),
    ),
    (
        "php.cookie_insecure",
        _php("session_set_cookie_params(['lifetime' => 0, 'httponly' => false]);"),
        _php("session_set_cookie_params(['lifetime' => 0, 'httponly' => true]);"),
    ),
    (
        "php.cookie_insecure",
        _php("setcookie('sid', $v, 0, '/', '', false, true);"),
        _php("setcookie('sid', $v, 0, '/', '', true, true);"),
    ),
    (
        "php.cookie_insecure",
        _php("ini_set('session.cookie_secure', '0');"),
        _php("ini_set('session.cookie_secure', '1');"),
    ),
    (
        "php.weak_cipher",
        _php("$c = openssl_encrypt($d, 'des-ede3-cbc', $k, 0, $iv);"),
        _php("$c = openssl_encrypt($d, 'aes-256-gcm', $k, 0, $iv, $tag);"),
    ),
    (
        "php.weak_cipher",
        _php("$c = openssl_decrypt($d, 'AES-128-ECB', $k);"),
        _php("$c = openssl_decrypt($d, 'AES-128-CBC', $k, 0, $iv);"),
    ),
    (
        "php.weak_cipher",
        _php("$c = mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $k, $d, MCRYPT_MODE_ECB);"),
        _php("$c = mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $k, $d, MCRYPT_MODE_CBC, $iv);"),
    ),
    (
        "php.bind_all_interfaces",
        _php("$s = stream_socket_server('tcp://0.0.0.0:8000', $no, $err);"),
        _php("$s = stream_socket_server('tcp://127.0.0.1:8000', $no, $err);"),
    ),
    (
        "php.bind_all_interfaces",
        _php("socket_bind($sock, '0.0.0.0', 8080);"),
        _php("socket_bind($sock, '127.0.0.1', 8080);"),
    ),
]


@pytest.mark.parametrize(("rule_id", "vulnerable", "twin"), CASES)
def test_rule_fires_on_vulnerable_line_and_not_on_twin(
    rule_id: str, vulnerable: str, twin: str
) -> None:
    assert not _tree(vulnerable.encode()).root_node.has_error
    assert not _tree(twin.encode()).root_node.has_error
    assert _scan(vulnerable) == [(rule_id, 3)]
    assert _scan(twin) == []


def test_every_php_rule_has_cases_and_a_pinned_table_entry() -> None:
    ids = {rule.rule_id for rule in PHP_RULES}
    assert ids == {case[0] for case in CASES}
    expected = {
        "php.eval": ("CWE-95", Severity.HIGH),
        "php.shell_exec": ("CWE-78", Severity.HIGH),
        "php.unserialize": ("CWE-502", Severity.HIGH),
        "php.include_variable": ("CWE-98", Severity.HIGH),
        "php.sql_concat": ("CWE-89", Severity.HIGH),
        "php.weak_hash": ("CWE-916", Severity.MEDIUM),
        "php.tls_verify_off": ("CWE-295", Severity.HIGH),
        "php.insecure_random": ("CWE-338", Severity.LOW),
        "php.cors_any_origin_credentials": ("CWE-942", Severity.HIGH),
        "php.cors_any_origin": ("CWE-942", Severity.LOW),
        "php.tls_old_version": ("CWE-326", Severity.MEDIUM),
        "php.cookie_insecure": ("CWE-614", Severity.MEDIUM),
        "php.weak_cipher": ("CWE-327", Severity.MEDIUM),
        "php.bind_all_interfaces": ("CWE-1327", Severity.INFO),
    }
    assert {i: (RULES[i].cwe, RULES[i].severity) for i in ids} == expected
    assert {rule.language for rule in PHP_RULES} == {"php"}
    assert all(rule.words for rule in PHP_RULES)
    assert RULES["php.insecure_random.test_path"].severity is Severity.INFO
    network = {i for i in ids if i.split(".")[1] in ("bind_all_interfaces", "tls_old_version")}
    network |= {i for i in ids if i.split(".")[1].startswith(("cors_", "cookie_"))}
    assert {i for i in ids if RULES[i].category == "network"} == network
    for i in ids | {"php.insecure_random.test_path"}:
        text = (RULES[i].plain + RULES[i].explanation + RULES[i].remediation).lower()
        assert not re.search(r"\bsafe\b", text), i


# Near misses that guard recall: (source, line).
DETECTED = [
    (_php("exec(\n$c\n);"), 3),  # the call's first line
    (_php("exec(/* why */ $c);"), 3),
    (_php("exec(command: $c);"), 3),  # a named argument
    (_php("system(sprintf('ls %s', $d));"), 3),
    (_php('eval("return {$o->f()};");'), 3),
    (_php("include($dir . '/x.php');"), 3),
    (_php("$r = $db?->query('SELECT ' . $c);"), 3),
    (_php("$q = $db->query(<<<SQL\nSELECT * FROM t WHERE a = $a\nSQL);"), 3),
    (_php("$h = MD5_wrap(md5($pass_word));"), 3),
    (_php("$o = [CURLOPT_SSL_VERIFYHOST => false];"), 3),  # any array element
    (_php('header("access-control-allow-origin:*");'), 3),
    (_php("ini_set('session.cookie_httponly', 0);"), 3),
    (_php("$c = openssl_encrypt($d, 'rc4', $k);"), 3),
    (_php("$s = stream_socket_server('udp://[::]:53');"), 3),
    (_php("function makeToken() { return mt_rand(); }"), 3),
    ("<?php\nclass A {\n  public function apiKey() { return uniqid(); }\n}\n", 3),
    ("<html><body>\n<?php\n$out = shell_exec($c); ?>\n</body></html>\n", 3),  # PHP in a page
]


@pytest.mark.parametrize(("source", "line"), DETECTED)
def test_near_misses_are_detected(source: str, line: int) -> None:
    hits = _scan(source)
    assert len(hits) == 1 and hits[0][1] == line, hits


# False-positive probes: same names, other shapes.
NOT_FIRING = [
    _php("$this->exec($c);"),  # a method, not the function
    _php("Process::exec($c);"),
    _php("exec('ls ' . PHP_EOL);"),
    _php("$o = `uptime`;"),
    _php("$o = unserialize('a:0:{}');"),
    _php("include 'a' . '.php';"),
    _php("require_once __DIR__ . DIRECTORY_SEPARATOR . 'b.php';"),
    _php("$db->query('SELECT 1');"),
    _php("$db->query($sql);"),
    _php('$db->query("SELECT 1");'),
    _php("$h = md5($content);"),
    _php("$h = sha1_file($pass);"),
    _php("$h = hash('sha256', $password);"),
    _php("curl_setopt($ch, CURLOPT_RETURNTRANSFER, false);"),
    _php("$o = ['verify' => true, 'debug' => false];"),
    _php("$n = mt_rand(1, 6);"),
    _php("$page = rand();"),
    _php("$tokenizer = rand();"),  # not a whole token part
    _php("header('X-Frame-Options: *');"),
    _php("header('Access-Control-Allow-Methods: *');"),
    _php("$h->set('Access-Control-Allow-Headers', '*');"),
    _php("$v = CURL_SSLVERSION_TLSv1_3;"),
    _php("if ($v == CURL_SSLVERSION_TLSv1) { return; }"),  # a comparison, not a setting
    _php("setcookie('sid', $v, ['secure' => $https]);"),
    _php("setcookie('sid', $v, 0, '/', '', $https, true);"),
    _php("ini_set('display_errors', '0');"),
    _php("$c = openssl_encrypt($d, $method, $k);"),
    _php("$c = openssl_encrypt($d, 'aes-256-cbc', $k, 0, $iv);"),
    _php("$c = openssl_encrypt($d, 'chacha20-poly1305', $k, 0, $iv);"),
    _php("socket_connect($sock, '0.0.0.0', 80);"),
    _php("$s = stream_socket_client('tcp://0.0.0.0:80');"),
    _php("// eval($code); exec($c); include $p; md5($password);"),
    "<?php\n/* curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false); */\n",
    "<html><p>eval($code); exec($c)</p></html>\n",  # HTML text, not PHP
]


@pytest.mark.parametrize("source", NOT_FIRING)
def test_false_positive_probes_do_not_fire(source: str) -> None:
    assert _scan(source) == []


# Documented limits: these are NOT detected (the module docstring and rule text say so). If one
# starts firing, update the wording.
NOT_DETECTED = [
    _php("EXEC($c);"),  # another case
    _php("$f = 'system'; $f($c);"),
    _php("call_user_func('system', $c);"),
    _php("$sql = 'SELECT ' . $c;\n$db->query($sql);"),
    _php("$h = md5($pwd);"),
    _php("curl_setopt($ch, CURLOPT_SSLVERSION, $version);"),
    _php("header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);"),
    _php("return ['allowed_origins' => ['*'], 'supports_credentials' => true];"),
    _php("setcookie('sid', $v);"),  # flags left out
    _php("$c = new SocketServer('0.0.0.0:8080');"),
    _php("$t = JWT::decode($jwt, $key, ['none']);"),
]


@pytest.mark.parametrize("source", NOT_DETECTED)
def test_documented_limits_are_not_detected(source: str) -> None:
    assert _scan(source) == []


def test_one_hit_per_rule_per_line_and_lines_in_order() -> None:
    source = _php("exec($a); system($b);\neval($c);\n$h = md5($password);")
    assert _scan(source) == [("php.shell_exec", 3), ("php.eval", 4), ("php.weak_hash", 5)]


def test_cors_with_credentials_is_one_high_finding_not_two() -> None:
    source = _php(
        "$r->headers->set('Access-Control-Allow-Credentials', 'true');\n"
        "$r->headers->set('Access-Control-Allow-Origin', '*');"
    )
    assert _scan(source) == [("php.cors_any_origin_credentials", 4)]


def test_many_matches_capped_at_20_per_rule_per_file_and_counted() -> None:
    budget = Budget(60)
    hits = _scan(_php("eval($c);\n" * 10_000), budget)
    assert hits == [("php.eval", n) for n in range(3, 23)]
    assert budget.skipped == {"rule_cap": 9_980}


def test_no_full_secret_in_a_snippet() -> None:
    data = _php("exec('curl -H AKIAABCDEFGHIJKLMNOP ' . $c);").encode()
    (hit,) = scan(_tree(data), data, Budget(60))
    assert "AKIA" not in hit.snippet and hit.snippet.startswith("(line not shown")


def test_syntax_error_file_still_scanned() -> None:
    assert _scan(_php("$x = (;\neval($c);")) == [("php.eval", 4)]


def _bounded(source: str) -> tuple[list[tuple[str, int]], Budget, float]:
    budget = Budget(60)
    t0 = time.perf_counter()
    hits = _scan(source, budget)
    return hits, budget, time.perf_counter() - t0


def test_long_written_out_arguments_are_walked_within_the_file_allowance() -> None:
    # Nested calls each walk their own (overlapping) arguments; the walks share one allowance
    # per file, so 1,000 nested md5 calls of a long literal chain stay linear, and the checks
    # past it are counted as rule_cap, not made.
    chain = "'a' . " * 20_000
    source = _php("md5(" * 1_000 + chain + "'a'" + ")" * 1_000 + ";\nmd5($password);")
    hits, budget, seconds = _bounded(source)
    assert hits == [] and seconds < 5
    assert budget.skipped.get("rule_cap", 0) >= 1


def test_many_arguments_and_array_items_are_read_once_and_capped() -> None:
    items = "'a' => 1, " * 5_000
    many = "$a, " * 100_000
    source = _php(
        f"setcookie('sid', $v, [{items}'secure' => false]);\n"
        f"exec($c, {many}$a);\n"
        f"$o = unserialize($d, [{items}'allowed_classes' => false]);"
    )
    hits, budget, seconds = _bounded(source)
    # The flag and the option are past the items read (counted); exec reads one argument.
    assert hits == [("php.shell_exec", 4), ("php.unserialize", 5)] and seconds < 5
    assert budget.skipped == {"rule_cap": 2}


def test_random_deep_in_nested_code_is_found_within_the_allowance() -> None:
    n = 3_000
    source = "<?php\nfunction makeToken() {\n" + "if ($a) { " * n + "$x = rand();" + " }" * n
    hits, budget, seconds = _bounded(source + "\n}\n")
    assert hits == [("php.insecure_random", 3)] and budget.skipped == {} and seconds < 5


def test_code_nested_past_the_query_depth_is_counted() -> None:
    n = 70_000
    source = _php("eval($a);\n$x = " + "(" * n + "eval($b)" + ")" * n + ";")
    hits, budget, seconds = _bounded(source)
    assert hits == [("php.eval", 3)] and budget.skipped == {"too_deep": 1}
    assert seconds < 5


def test_invalid_utf8_and_crlf_files_are_scanned() -> None:
    data = b"<?php\r\n$s = '\xff\xfe';\r\neval($c);\r\n"
    assert [(h.rule_id, h.line) for h in scan(_tree(data), data, Budget(60))] == [("php.eval", 3)]


def _zip(files: dict[str, bytes]) -> AnalysisInput:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return AnalysisInput(InputType.REPOSITORY, "repo.zip", buf.getvalue(), ())


def test_engine_runs_php_rules_on_php_files_and_counts_them() -> None:
    vulnerable = _php("eval($code);").encode()
    repo = {n: vulnerable for n in ("a.php", "views/b.phtml", "c.txt")}
    findings = CodebaseEngine().analyze(_zip(repo)).findings
    assert all(f.confidence is None for f in findings)
    found = sorted((f.rule_id, f.file_path, f.line_start) for f in findings if f.line_start)
    assert found == [("php.eval", "a.php", 3)]  # .phtml templates are not parsed
    inventory = next(f.evidence for f in findings if f.rule_id == "code.inventory")
    assert inventory == "source:php 1, other 2"


def test_insecure_random_in_test_folders_is_info_and_does_not_make_review() -> None:
    from tervon.verdict import verdict

    random = _php("$token = mt_rand();").encode()
    repo = {"tests/Unit/TokenTest.php": random, "src/Ok.php": b"<?php echo 1;\n"}
    findings = CodebaseEngine().analyze(_zip(repo)).findings
    hits = [(f.rule_id, f.severity) for f in findings if f.line_start]
    assert hits == [("php.insecure_random.test_path", Severity.INFO)]
    pairs = [("codebase", f.severity.value) for f in findings]
    assert verdict(pairs, "repository") == "no_rule_matched"
    findings = CodebaseEngine().analyze(_zip({"src/Token.php": random})).findings
    assert [(f.rule_id, f.severity) for f in findings if f.line_start] == [
        ("php.insecure_random", Severity.LOW)
    ]


def test_network_literals_are_read_in_php_strings() -> None:
    source = _php("$u = 'ftp://files.acme-corp.com/a';\n$v = \"http://10.1.2.3/x\";")
    findings = CodebaseEngine().analyze(_zip({"a.php": source.encode()})).findings
    got = sorted((f.rule_id, f.line_start) for f in findings if f.line_start)
    assert got == [("net.cleartext_url", 3), ("net.plain_http", 4), ("net.private_ip", 4)]


def test_credentials_search_is_linear_on_hostile_whitespace() -> None:
    # A file with an any-origin header is searched once for an Allow-Credentials: true header.
    # Two `\s*` around an optional quote backtracked quadratically (40,000 spaces took 7.2 s).
    for gap in (" ", "' ", "'\t"):
        filler = "// access-control-allow-credentials:" + gap * 400_000 + "x\n"
        source = _php("header('Access-Control-Allow-Origin: *');\n" + filler)
        hits, budget, seconds = _bounded(source)
        assert hits == [("php.cors_any_origin", 3)] and seconds < 2, (gap, seconds)


def test_credentials_in_an_array_header_form_make_the_high_rule() -> None:
    source = _php(
        "$h = ['Access-Control-Allow-Credentials' => 'true'];\n"
        "header('Access-Control-Allow-Origin: *');"
    )
    assert _scan(source) == [("php.cors_any_origin_credentials", 4)]


def test_weak_hash_names_in_upper_case_are_read() -> None:
    assert _scan(_php("$h = hash('MD5', $password);")) == [("php.weak_hash", 3)]
    assert _scan(_php("$h = hash('SHA1', $pass);")) == [("php.weak_hash", 3)]


def test_tls_old_version_text_says_tlsv1_negotiates_up() -> None:
    assert "negotiate" in RULES["php.tls_old_version"].explanation
