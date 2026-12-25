"""Rust pattern rules: each vulnerable snippet fires on its line, its safe-shaped twin does not,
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
from tervon.engines.codebase.lang_rust import RULES as RUST_RULES
from tervon.engines.codebase.lang_rust import scan
from tervon.engines.codebase.parsers import parse, parse_bounded
from tervon.engines.codebase.rules import RULES
from tervon.intake.types import InputType


def _tree(data: bytes) -> tree_sitter.Tree:
    tree = parse_bounded("rust", data, 3.0, lambda: False)  # as the engine parses
    assert tree is not None
    return tree


def _scan(source: str, budget: Budget | None = None) -> list[tuple[str, int]]:
    data = source.encode()
    hits = scan(_tree(data), data, budget or Budget(60))
    return [(h.rule_id, h.line) for h in hits]


def _rs(body: str) -> str:
    """A file whose `body` (one or more lines) starts on line 3, inside a function."""
    return (
        f"use std::process::Command;\nfn handle(cmd: &str, id: i64, conn: &Conn) {{\n{body}\n}}\n"
    )


# (rule id, vulnerable code, its safe-shaped twin); the vulnerable line is line 3.
CASES = [
    ("rust.unsafe_block", _rs("let p = unsafe { *ptr };"), _rs("let p = *boxed;")),
    (
        "rust.shell_command",
        _rs('let o = Command::new("sh").arg("-c").arg(cmd).output();'),
        _rs('let o = Command::new("ls").arg("-l").arg(cmd).output();'),
    ),
    (
        "rust.shell_command",
        _rs('let o = Command::new("bash").args(["-c", &format!("ls {}", cmd)]).output();'),
        _rs('let o = Command::new("bash").args(["-c", "ls -l"]).output();'),
    ),
    (
        "rust.shell_command",
        _rs('let o = std::process::Command::new("/bin/sh").args(&["-lc", cmd]).status();'),
        _rs('let o = std::process::Command::new("/bin/sh").arg("script.sh").arg(cmd).status();'),
    ),
    (
        "rust.shell_command",
        _rs('let o = Command::new("cmd").args(vec!["/C", cmd]).output();'),
        _rs('let o = Command::new("cmd").args(vec!["/C", "dir"]).output();'),
    ),
    (
        "rust.tls_verify_off",
        _rs("let c = reqwest::Client::builder().danger_accept_invalid_certs(true).build();"),
        _rs("let c = reqwest::Client::builder().danger_accept_invalid_certs(false).build();"),
    ),
    (
        "rust.tls_verify_off",
        _rs("let t = TlsConnector::builder().danger_accept_invalid_hostnames(true).build();"),
        _rs("let t = TlsConnector::builder().build();"),
    ),
    (
        "rust.tls_verify_off",
        _rs("b.set_verify(SslVerifyMode::NONE);\nlet c = SslConnector::builder(m);"),
        _rs("b.set_verify(SslVerifyMode::PEER);\nlet c = SslConnector::builder(m);"),
    ),
    ("rust.weak_hash", _rs("let d = md5::compute(data);"), _rs("let d = Sha256::digest(data);")),
    ("rust.weak_hash", _rs("let mut h = Md5::new();"), _rs("let mut h = Sha512::new();")),
    ("rust.weak_hash", _rs("let mut h = Sha1::new();"), _rs("let mut h = Sha3_256::new();")),
    (
        "rust.weak_hash",
        _rs("let d = hash(MessageDigest::md5(), data);"),
        _rs("let d = hash(MessageDigest::sha256(), data);"),
    ),
    (
        "rust.sql_format",
        _rs('let r = sqlx::query(&format!("SELECT * FROM t WHERE id = {}", id)).fetch_all(&p);'),
        _rs('let r = sqlx::query("SELECT * FROM t WHERE id = $1").bind(id).fetch_all(&p);'),
    ),
    (
        "rust.sql_format",
        _rs('conn.execute(&format!("DELETE FROM t WHERE id = {id}"), [])?;'),
        _rs('conn.execute("DELETE FROM t WHERE id = ?1", [id])?;'),
    ),
    (
        "rust.sql_format",
        _rs('let r = client.query(format!("SELECT {} FROM t", col).as_str(), &[])?;'),
        _rs('let r = client.query("SELECT a FROM t WHERE b = $1", &[&id])?;'),
    ),
    (
        "rust.sql_format",
        _rs("let r = diesel::sql_query(format!(\"SELECT * FROM t WHERE n = '{}'\", n));"),
        _rs('let r = sqlx::query!("SELECT * FROM t WHERE id = $1", id);'),  # checked at build
    ),
    (
        "rust.bind_all_interfaces",
        _rs('let l = TcpListener::bind("0.0.0.0:8080").await?;'),
        _rs('let l = TcpListener::bind("127.0.0.1:8080").await?;'),
    ),
    (
        "rust.bind_all_interfaces",
        _rs('HttpServer::new(app).bind(("0.0.0.0", 8080))?.run().await'),
        _rs('HttpServer::new(app).bind(("127.0.0.1", 8080))?.run().await'),
    ),
    (
        "rust.bind_all_interfaces",
        _rs("let addr = SocketAddr::from(([0, 0, 0, 0], 3000));"),
        _rs("let addr = SocketAddr::from(([127, 0, 0, 1], 3000));"),
    ),
    (
        "rust.cors_any_origin",
        _rs("let cors = CorsLayer::new().allow_origin(Any);"),
        _rs(
            'let cors = CorsLayer::new().allow_origin("https://a.example".parse::<HeaderValue>()?);'
        ),
    ),
    (
        "rust.cors_any_origin",
        _rs("let cors = CorsLayer::permissive();"),
        _rs("let cors = CorsLayer::new();"),
    ),
    (
        "rust.cors_any_origin",
        _rs("let cors = Cors::default().allow_any_origin();"),
        _rs('let cors = Cors::default().allowed_origin("https://a.example");'),
    ),
    (
        "rust.cors_any_origin_credentials",
        _rs("let cors = Cors::permissive();"),  # actix-cors: any origin, credentials supported
        _rs("let cors = Cors::default();"),
    ),
    (
        "rust.cors_any_origin_credentials",
        _rs("let cors = CorsLayer::very_permissive();"),
        _rs("let cors = CorsLayer::new().allow_credentials(true);"),
    ),
    (
        "rust.cors_any_origin_credentials",
        _rs(
            "let c = CorsLayer::new().allow_origin(AllowOrigin::mirror_request())\n"
            "    .allow_credentials(true);"
        ),
        _rs(
            "let c = CorsLayer::new().allow_origin(AllowOrigin::exact(o))\n"
            "    .allow_credentials(true);"
        ),
    ),
    (
        "rust.cors_any_origin",
        _rs('h.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));'),
        _rs(
            'h.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("https://a.example"));'
        ),
    ),
    (
        "rust.cookie_insecure",
        _rs('let c = Cookie::build(("id", v)).secure(false).http_only(true);'),
        _rs('let c = Cookie::build(("id", v)).secure(true).http_only(true);'),
    ),
    (
        "rust.cookie_insecure",
        _rs("c.set_http_only(false);"),
        _rs("c.set_http_only(true);"),
    ),
    (
        "rust.cookie_insecure",
        _rs("let s = SessionManagerLayer::new(store).with_secure(false);"),
        _rs("let s = SessionManagerLayer::new(store).with_secure(true);"),
    ),
    (
        "rust.tls_old_version",
        _rs("b.set_min_proto_version(Some(SslVersion::TLS1))?;"),
        _rs("b.set_min_proto_version(Some(SslVersion::TLS1_2))?;"),
    ),
    (
        "rust.tls_old_version",
        _rs("let t = TlsConnector::builder().min_protocol_version(Some(Protocol::Tlsv10));"),
        _rs("let t = TlsConnector::builder().min_protocol_version(Some(Protocol::Tlsv12));"),
    ),
    (
        "rust.weak_cipher",
        _rs("let c = encrypt(Cipher::des_ede3_cbc(), k, Some(iv), d)?;"),
        _rs("let c = encrypt(Cipher::aes_256_cbc(), k, Some(iv), d)?;"),
    ),
    (
        "rust.weak_cipher",
        _rs("let c = Cipher::aes_128_ecb();"),
        _rs("let c = Cipher::aes_128_gcm();"),
    ),
    (
        "rust.weak_cipher",
        _rs("let e = ecb::Encryptor::<Aes128>::new(&key.into());"),
        _rs("let e = cbc::Encryptor::<Aes128>::new(&key.into(), &iv.into());"),
    ),
    (
        "rust.weak_cipher",
        _rs("let c = des::Des::new_from_slice(&key)?;"),
        _rs("let c = Aes256::new_from_slice(&key)?;"),
    ),
    (
        "rust.jwt_no_verify",
        _rs("v.insecure_disable_signature_validation();"),
        _rs("v.validate_exp = false;"),  # another check, not the signature
    ),
    (
        "rust.jwt_no_verify",
        _rs("let t = dangerous_insecure_decode::<Claims>(&token)?;"),
        _rs("let t = decode::<Claims>(&token, &key, &v)?;"),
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


def test_every_rust_rule_has_cases_and_a_pinned_table_entry() -> None:
    ids = {rule.rule_id for rule in RUST_RULES}
    assert ids == {case[0] for case in CASES}
    expected = {
        "rust.unsafe_block": ("CWE-242", Severity.INFO),
        "rust.shell_command": ("CWE-78", Severity.HIGH),
        "rust.tls_verify_off": ("CWE-295", Severity.HIGH),
        "rust.weak_hash": ("CWE-327", Severity.MEDIUM),
        "rust.sql_format": ("CWE-89", Severity.HIGH),
        "rust.bind_all_interfaces": ("CWE-1327", Severity.INFO),
        "rust.cors_any_origin_credentials": ("CWE-942", Severity.HIGH),
        "rust.cors_any_origin": ("CWE-942", Severity.LOW),
        "rust.cookie_insecure": ("CWE-614", Severity.MEDIUM),
        "rust.tls_old_version": ("CWE-326", Severity.MEDIUM),
        "rust.weak_cipher": ("CWE-327", Severity.MEDIUM),
        "rust.jwt_no_verify": ("CWE-347", Severity.HIGH),
    }
    assert {i: (RULES[i].cwe, RULES[i].severity) for i in ids} == expected
    assert {rule.language for rule in RUST_RULES} == {"rust"}
    assert all(rule.words for rule in RUST_RULES)
    network = {i for i in ids if i.split(".")[1] in ("bind_all_interfaces", "tls_old_version")}
    network |= {i for i in ids if i.split(".")[1].startswith(("cors_", "cookie_"))}
    assert {i for i in ids if RULES[i].category == "network"} == network
    for i in ids:
        text = (RULES[i].plain + RULES[i].explanation + RULES[i].remediation).lower()
        assert not re.search(r"\bsafe\b", text), i


# Near misses that guard recall: (source, line).
DETECTED = [
    (_rs("unsafe {\n    libc::free(p);\n}"), 3),
    (_rs('let o = Command::new("sh")\n    .arg("-c")\n    .arg(cmd)\n    .output();'), 3),
    (_rs('let o = tokio::process::Command::new("zsh").arg("-c").arg(&cmd).spawn();'), 3),
    (_rs('let o = Command::new("bash").arg("-c").arg(format!("tar xf {}", cmd)).output();'), 3),
    (_rs('let o = Command::new("pwsh").args(["-Command", cmd]).output();'), 3),
    (_rs('let o = Command::new("bash").arg("-lc").arg(cmd).output();'), 3),
    (_rs('let o = Command::new("cmd.exe").arg("/C").arg(cmd).output();'), 3),
    (_rs('let o = Command::new("sh").arg("-ec").arg(self.script.clone()).output();'), 3),
    # A call chain's finding is on its first line.
    (_rs("let c = ClientBuilder::new()\n    .danger_accept_invalid_certs(true)\n    .build();"), 3),
    (_rs("let mut h = sha1::Sha1::new();"), 3),
    (_rs("let d = md5::Md5::digest(data);"), 3),
    (_rs("let d = openssl::sha::sha1(data);"), 3),
    (_rs('let r = sqlx::query_as::<_, U>(&format!("SELECT * FROM u WHERE n = {}", n));'), 3),
    (_rs('let r = query(&format!("SELECT * FROM u WHERE n = {}", n));'), 3),
    (_rs('conn.execute_batch(&format!("DROP TABLE {}", self.table))?;'), 3),
    (_rs('let r = pool.execute(&*format!("DELETE FROM t WHERE a = {}", a)).await?;'), 3),
    (_rs('let r = c.prepare(&std::format!("SELECT {}", id))?;'), 3),
    (_rs('let l = std::net::UdpSocket::bind("[::]:53")?;'), 3),
    (_rs('let l = TcpListener::bind(&"0.0.0.0:80".parse::<SocketAddr>().unwrap()).await?;'), 3),
    (_rs("let a = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 80);"), 3),
    (_rs("warp::serve(routes).run(([0, 0, 0, 0], 3030)).await;"), 3),
    (_rs('server.bind_rustls("0.0.0.0:443", cfg)?;'), 3),
    (_rs("let c = CorsLayer::new().allow_origin(tower_http::cors::Any);"), 3),
    (_rs("let c = CorsLayer::new().allow_origin(AllowOrigin::any());"), 3),
    (_rs('let c = Cors::default().allowed_origin("*");'), 3),
    (_rs("let c = Cors::default().send_wildcard();"), 3),
    (_rs('let r = HttpResponse::Ok().insert_header(("Access-Control-Allow-Origin", "*"));'), 3),
    (_rs('let r = b.header("access-control-allow-origin", "*");'), 3),
    (
        _rs("let c = Cors::default().allow_any_origin().supports_credentials();"),
        3,
    ),  # the HIGH rule (one finding)
    (_rs('let c = Cookie::build(("id", v))\n    .path("/")\n    .http_only(false);'), 3),
    (_rs("let m = SessionMiddleware::builder(s, k).cookie_secure(false).build();"), 3),
    (_rs("cookie.set_secure(false);"), 3),
    (_rs("b.set_max_proto_version(Some(SslVersion::TLS1_1))?;"), 3),
    (_rs("let t = TlsConnector::builder().min_protocol_version(Some(Protocol::Sslv3));"), 3),
    (_rs("let c = Cipher::rc4();"), 3),
    (_rs("let c = Cipher::bf_cbc();"), 3),
    (_rs("let c = TdesEde3::new(&key);\nuse des::TdesEde3;"), 3),  # a use of the crate
    (_rs("let c = rc4::Rc4::new(&key);"), 3),
    (_rs("let e = cbc::Encryptor::<Des>::new(&k, &iv);"), 3),
    (_rs("let t = jsonwebtoken::dangerous_insecure_decode::<C>(&token)?;"), 3),
]


@pytest.mark.parametrize(("source", "line"), DETECTED)
def test_near_misses_are_detected(source: str, line: int) -> None:
    hits = _scan(source)
    assert len(hits) == 1 and hits[0][1] == line, hits


def test_credentials_with_any_origin_is_one_high_finding_not_two() -> None:
    source = _rs("let c = Cors::default().allow_any_origin().supports_credentials();")
    assert _scan(source) == [("rust.cors_any_origin_credentials", 3)]


# False-positive probes: same names, other shapes, and normal idiomatic Rust.
NOT_FIRING = [
    _rs('let o = Command::new("ls").arg(cmd).output();'),
    _rs('let o = Command::new("git").args(["log", "-c", cmd]).output();'),
    _rs('let o = Command::new("sh").arg("-c").arg("ls -l | wc -l").output();'),
    _rs('let o = Command::new("sh").arg("-c").arg(SCRIPT).output();'),  # a constant
    _rs('let o = Command::new("sh").arg(script_path).output();'),  # a script file, no -c
    _rs("let o = Command::new(program).arg(cmd).output();"),
    _rs('let o = Command::new("sh").arg("-c").arg(format!("ls")).output();'),
    _rs("let r = client.danger_accept_invalid_certs(insecure);"),  # a setting, not written out
    _rs("b.set_verify(SslVerifyMode::NONE);\nlet a = SslAcceptor::mozilla_intermediate(m);"),
    _rs("let d = Sha256::new().chain_update(md5_hex);"),
    _rs("let h = Md5Hasher::default();"),
    _rs('let r = sqlx::query("SELECT 1").execute(&pool).await?;'),
    _rs('let r = conn.execute(&format!("VACUUM {}", TABLE), [])?;'),  # a constant
    _rs('let r = conn.execute(&format!("VACUUM"), [])?;'),
    _rs('let msg = format!("SELECT {}", id);\nlog::info!("{}", msg);'),
    _rs('let r = sqlx::query!("SELECT * FROM t WHERE id = {}", id);'),
    _rs('let q = Query::new(format!("{}", id));'),
    _rs('let l = TcpListener::bind("127.0.0.1:0")?;'),
    _rs("let l = TcpListener::bind(addr)?;"),
    _rs('let r = q.bind(id).bind("x");'),
    _rs("let a = SocketAddr::from(([127, 0, 0, 1], 8080));"),
    _rs("let c = CorsLayer::new().allow_origin(origins);"),
    _rs("let c = CorsLayer::new().allow_methods(Any).allow_headers(Any);"),
    _rs('h.insert(CONTENT_TYPE, HeaderValue::from_static("*"));'),
    _rs('map.insert("Access-Control-Allow-Origin", origin);'),
    _rs('let c = Cookie::build(("id", v)).secure(is_prod);'),
    _rs("let u = Url::builder().secure(false);"),  # not a cookie or session
    _rs("let w = ws::Config::default().http_only(false);"),
    _rs("b.set_min_proto_version(Some(SslVersion::TLS1_3))?;"),
    _rs("b.set_min_proto_version(None)?;"),
    _rs("let c = Cipher::chacha20_poly1305();"),
    _rs("let d = Descriptor::new(x);"),
    _rs("let i = Idea::new(title);"),  # a type of the program's own: no idea crate named
    _rs("let d = Des::new(x);\nuse crate::model::Des;"),
    _rs('let o = Command::new("powershell").args(["-ExecutionPolicy", "Bypass", "-File", p]);'),
    _rs('let o = Command::new("powershell").arg("-NonInteractive").arg(path).output();'),
    _rs("let v = Validation::new(Algorithm::HS256);"),
    _rs('// unsafe { x() }; Command::new("sh").arg("-c").arg(cmd); md5::compute(d);'),
    _rs('let s = "unsafe { x() } md5::compute(d)";'),
    _rs('let s = r#"Command::new("sh").arg("-c").arg(cmd)"#;'),
]


@pytest.mark.parametrize("source", NOT_FIRING)
def test_false_positive_probes_do_not_fire(source: str) -> None:
    assert _scan(source) == []


# Documented limits: these are NOT detected (the module docstring and rule text say so). If one
# starts firing, update the wording.
NOT_DETECTED = [
    _rs('let mut c = Command::new("sh");\nc.arg("-c").arg(cmd);'),  # not one chain
    _rs('let q = format!("SELECT * FROM t WHERE id = {}", id);\nconn.execute(&q, [])?;'),
    _rs('let r = conn.execute(&("SELECT * FROM t WHERE id = ".to_string() + &id), [])?;'),
    _rs('println!("{}", unsafe { *p });'),  # inside a macro's arguments
    _rs("unsafe fn raw(p: *const u8) -> u8 { *p }"),  # unsafe functions are not reported
    _rs("let d = compute(data);"),  # md5's compute imported by name
    _rs("let d = <Md5 as Digest>::digest(data);"),
    _rs("let c = rustls::ClientConfig::builder().dangerous().with_custom_certificate_verifier(v);"),
    _rs('let c = Config::load();\nlet o = Command::new("sh").arg("-c").arg(Config::cmd());'),
    _rs("let a = Ipv4Addr::UNSPECIFIED;"),
    _rs('let o = Command::new("sh").arg("-xc").arg(cmd).output();'),  # combined flags not read
]


@pytest.mark.parametrize("source", NOT_DETECTED)
def test_documented_limits_are_not_detected(source: str) -> None:
    assert _scan(source) == []


def test_one_hit_per_rule_per_line_and_lines_in_order() -> None:
    source = _rs("unsafe { a() }; unsafe { b() }\nlet d = md5::compute(x);\nlet c = Cipher::rc4();")
    assert _scan(source) == [
        ("rust.unsafe_block", 3),
        ("rust.weak_hash", 4),
        ("rust.weak_cipher", 5),
    ]


def test_many_matches_capped_at_20_per_rule_per_file_and_counted() -> None:
    budget = Budget(60)
    hits = _scan(_rs("unsafe { f() }\n" * 10_000), budget)
    assert hits == [("rust.unsafe_block", n) for n in range(3, 23)]
    assert budget.skipped == {"rule_cap": 9_980}


def test_no_full_secret_in_a_snippet() -> None:
    data = _rs(
        'let o = Command::new("sh").arg("-c").arg(format!("x AKIAABCDEFGHIJKLMNOP {}", cmd));'
    )
    data_b = data.encode()
    (hit,) = scan(_tree(data_b), data_b, Budget(60))
    assert "AKIA" not in hit.snippet and hit.snippet.startswith("(line not shown")


def test_syntax_error_file_still_scanned() -> None:
    assert _scan(_rs("let x = (;\nlet d = md5::compute(x);")) != []


def _bounded(source: str) -> tuple[list[tuple[str, int]], Budget, float]:
    budget = Budget(60)
    t0 = time.perf_counter()
    hits = _scan(source, budget)
    return hits, budget, time.perf_counter() - t0


def test_long_command_chains_and_argument_lists_are_bounded_and_counted() -> None:
    # One Command chain of 5,000 .arg links and an args array of 100,000 items: the chain is
    # read for at most MAX_LINKS links and each list for ITEMS items (both counted). (The
    # method-call query itself grows with the square of a chain's length, as in the other
    # languages; a longer chain reaches the deadline, which is counted.)
    chain = 'let o = Command::new("sh").arg("-c")' + '.arg("a")' * 5_000 + ".arg(cmd);"
    items = '"a", ' * 100_000
    array = f'let p = Command::new("sh").args(["-c", {items}cmd]);'
    for body in (chain, array):
        hits, budget, seconds = _bounded(_rs(body))
        assert hits == [] and seconds < 5, seconds
        assert budget.skipped.get("rule_cap", 0) >= 1


def test_format_arguments_are_walked_within_the_file_allowance() -> None:
    # 200 nested parentheses in format! calls around a long list of literals: each SQL check
    # walks its own macro tokens, all sharing one allowance per file (the rest counted as
    # rule_cap).
    inner = '"a", ' * 20_000 + '"a"'
    for _ in range(200):
        inner = f'"{{}}", ({inner})'
    lines = "\n".join(f"conn.execute(&format!({inner}), []);" for _ in range(10))
    hits, budget, seconds = _bounded(_rs(lines))  # 1 MB, under the parse limit when idle
    assert hits == [] and seconds < 5, seconds
    assert budget.skipped.get("rule_cap", 0) >= 1


def test_code_nested_past_the_query_depth_is_counted() -> None:
    n = 70_000
    source = _rs("unsafe { a() };\nlet x = " + "(" * n + "unsafe { b() }" + ")" * n + ";")
    hits, budget, seconds = _bounded(source)
    assert hits == [("rust.unsafe_block", 3)] and budget.skipped == {"too_deep": 1}
    assert seconds < 5


def test_many_matches_deep_in_nested_code_stay_fast() -> None:
    # Matches 20,000 levels deep: their checks look at parents, which tree-sitter finds going
    # down from the root; capped at 1,000 examined per rule per file.
    n = 20_000
    calls = "x.secure(false); x.bind(y); x.allow_origin(z); " * 1_500
    source = "fn f() {" + "{" * n + calls + "}" * n + "}\n"
    hits, budget, seconds = _bounded(source)
    assert hits == [] and seconds < 5, seconds


def test_invalid_utf8_and_crlf_files_are_scanned() -> None:
    data = b'fn f() {\r\n let s = "\xff\xfe";\r\n unsafe { g() }\r\n}\r\n'
    hits = scan(_tree(data), data, Budget(60))
    assert [(h.rule_id, h.line) for h in hits] == [("rust.unsafe_block", 3)]


def test_credentials_search_is_linear_on_hostile_whitespace() -> None:
    # A file with an any-origin setting is searched once for credentials turned on.
    for filler in ("allow_credentials(" + " " * 400_000, "allow_credentials(" + "\t" * 400_000):
        source = _rs("let c = CorsLayer::permissive();\n// " + filler + "x")
        hits, budget, seconds = _bounded(source)
        assert hits == [("rust.cors_any_origin", 3)] and seconds < 2, seconds


def test_format_placeholder_search_is_linear_on_hostile_braces() -> None:
    # The format string is searched once for an inline {name} placeholder.
    for fill in ("{" * 400_000, "{{" * 200_000, "{_" * 200_000):
        source = _rs(f'conn.execute(&format!("{fill}"), []);')
        hits, budget, seconds = _bounded(source)
        assert seconds < 2, seconds


def _zip(files: dict[str, bytes]) -> AnalysisInput:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return AnalysisInput(InputType.REPOSITORY, "repo.zip", buf.getvalue(), ())


def test_engine_runs_rust_rules_on_rust_files_and_counts_them() -> None:
    vulnerable = _rs("let d = md5::compute(cmd);").encode()
    repo = {n: vulnerable for n in ("src/a.rs", "target/debug/b.rs", "c.txt")}
    findings = CodebaseEngine().analyze(_zip(repo)).findings
    assert all(f.confidence is None for f in findings)
    found = sorted((f.rule_id, f.file_path, f.line_start) for f in findings if f.line_start)
    assert found == [("rust.weak_hash", "src/a.rs", 3)]  # target/ is a build folder
    inventory = next(f.evidence for f in findings if f.rule_id == "code.inventory")
    assert inventory == "source:rust 1, vendor 1, other 1"


def test_network_literals_are_read_in_rust_strings() -> None:
    source = _rs(
        'let u = "ftp://files.acme-corp.com/a";\nlet v = r#"http://10.1.2.3/x"#;\n'
        'println!("telnet://router.acme-corp.com");\n'  # a string inside a macro is read
        'let w = format!("ftp://{}/a", host);'  # built from parts
    )
    findings = CodebaseEngine().analyze(_zip({"a.rs": source.encode()})).findings
    got = sorted((f.rule_id, f.line_start) for f in findings if f.line_start)
    assert got == [
        ("net.cleartext_url", 3),
        ("net.cleartext_url", 5),
        ("net.plain_http", 4),
        ("net.private_ip", 4),
    ]


def test_value_and_chain_checks_deep_in_nested_code_stay_bounded() -> None:
    # Checks 20,000 levels deep: format! tokens that are not values, Command chains of 50
    # links and a path argument of 2,000 lower-case segments, many times. Their walks are
    # counted in the file's allowance (going down from the root), not made through parent links.
    n = 20_000
    sql = 'conn.execute(&format!("{}", ' + "A, B::C, D(E), " * 2_000 + "), []); "
    chain = 'Command::new("sh")' + '.arg("a")' * 50 + "; "
    path = 'Command::new("sh").arg("-c").arg(' + "a::" * 2_000 + "B); "
    for body in (sql * 50, chain * 1_000, path * 50):
        data = ("fn f() {" + "{" * n + body + "}" * n + "}\n").encode()
        tree = parse("rust", data)  # parse_bounded's sampling may refuse deep code on a busy host
        t0 = time.perf_counter()
        hits = scan(tree, data, Budget(60))
        seconds = time.perf_counter() - t0
        assert hits == [] and seconds < 5, seconds
