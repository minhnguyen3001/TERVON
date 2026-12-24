"""Java pattern rules: each vulnerable snippet fires on its line, its safe-shaped twin does not,
and the near misses below pin what is (and is not) detected. All code here is synthetic and is
only parsed, never run."""

import io
import time
import zipfile

import pytest
import tree_sitter

from tervon.engines.base import AnalysisInput, Severity
from tervon.engines.codebase import CodebaseEngine
from tervon.engines.codebase.budget import Budget
from tervon.engines.codebase.lang_java import RULES as JAVA_RULES
from tervon.engines.codebase.lang_java import scan
from tervon.engines.codebase.parsers import parse, parse_bounded
from tervon.engines.codebase.rules import RULES
from tervon.intake.types import InputType


def _tree(data: bytes) -> tree_sitter.Tree:
    tree = parse_bounded("java", data, 3.0, lambda: False)  # as the engine parses
    assert tree is not None
    return tree


def _scan(source: str, budget: Budget | None = None) -> list[tuple[str, int]]:
    data = source.encode()
    hits = scan(_tree(data), data, budget or Budget(60))
    return [(h.rule_id, h.line) for h in hits]


def _method(body: str) -> str:
    """`body` (one or more lines) inside a method; its first line is line 2."""
    return f"class A {{ void m(String c, Connection conn) throws Exception {{\n{body}\n}} }}\n"


# (rule id, vulnerable code, its safe-shaped twin); the vulnerable line is line 2.
CASES = [
    (
        "java.runtime_exec",
        _method('Runtime.getRuntime().exec("ls " + c);'),
        _method('Runtime.getRuntime().exec("ls -l");'),
    ),
    (
        "java.runtime_exec",
        _method('java.lang.Runtime.getRuntime().exec(new String[] {"sh", "-c", c});'),
        _method('java.lang.Runtime.getRuntime().exec(new String[] {"ls", "-l"});'),
    ),
    (
        "java.runtime_exec",
        "class A { Runtime rt = Runtime.getRuntime();\nvoid m(String c) { rt.exec(c); } }\n",
        'class A { Runtime rt = Runtime.getRuntime();\nvoid m(String c) { rt.exec("ls"); } }\n',
    ),
    (
        "java.sql_concat",
        _method('conn.createStatement().executeQuery("SELECT * FROM t WHERE id = " + c);'),
        _method('conn.prepareStatement("SELECT * FROM t WHERE id = ?").setString(1, c);'),
    ),
    (
        "java.sql_concat",
        _method('stmt.executeUpdate(String.format("DELETE FROM t WHERE id = %s", c));'),
        _method('stmt.executeUpdate("DELETE FROM t WHERE " + "id = 1");'),
    ),
    (
        "java.sql_concat",
        _method('PreparedStatement p = conn.prepareStatement("SELECT " + c + " FROM t");'),
        _method('PreparedStatement p = conn.prepareStatement("SELECT a FROM t WHERE b = ?");'),
    ),
    (
        "java.sql_concat",
        _method('stmt.addBatch("INSERT INTO t VALUES (\'" + c + "\')");'),
        _method('batch.add("INSERT INTO t VALUES (\'" + c + "\')");'),
    ),
    (
        "java.object_input_stream",
        _method("Object o = new ObjectInputStream(in).readObject();"),
        _method("Object o = new DataInputStream(in).readUTF();"),
    ),
    (
        "java.object_input_stream",
        _method("ObjectInputStream s = new java.io.ObjectInputStream(sock.getInputStream());"),
        _method("ObjectOutputStream s = new ObjectOutputStream(sock.getOutputStream());"),
    ),
    (
        "java.xxe_default_factory",
        _method("DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\nf.parse(x);"),
        _method(
            "DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\n"
            'f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);'
        ),
    ),
    (
        "java.xxe_default_factory",
        _method("SAXParser p = SAXParserFactory.newInstance().newSAXParser();"),
        _method(
            "SAXParserFactory s = SAXParserFactory.newInstance();\n"
            'f.setFeature("http://xml.org/sax/features/external-general-entities", false);'
        ),
    ),
    (
        "java.xxe_default_factory",
        _method("XMLInputFactory x = XMLInputFactory.newFactory();"),
        _method(
            "XMLInputFactory x = XMLInputFactory.newFactory();\n"
            "x.setProperty(XMLInputFactory.SUPPORT_DTD, false);"
        ),
    ),
    (
        "java.xxe_default_factory",
        _method("var f = javax.xml.parsers.DocumentBuilderFactory.newDefaultInstance();"),
        _method(
            "var f = javax.xml.parsers.DocumentBuilderFactory.newDefaultInstance();\n"
            'f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", Boolean.TRUE);'
        ),
    ),
    (
        "java.weak_hash",
        _method('MessageDigest md = MessageDigest.getInstance("MD5");'),
        _method('MessageDigest md = MessageDigest.getInstance("SHA-256");'),
    ),
    (
        "java.weak_hash",
        _method('byte[] d = java.security.MessageDigest.getInstance("sha-1").digest(b);'),
        _method('byte[] d = java.security.MessageDigest.getInstance("SHA-512").digest(b);'),
    ),
    (
        "java.weak_cipher",
        _method('Cipher k = Cipher.getInstance("DES/CBC/PKCS5Padding");'),
        _method('Cipher k = Cipher.getInstance("AES/GCM/NoPadding");'),
    ),
    (
        "java.weak_cipher",
        _method('Cipher k = Cipher.getInstance("AES/ECB/PKCS5Padding");'),
        _method('Cipher k = Cipher.getInstance("AES/CBC/PKCS5Padding");'),
    ),
    (
        "java.weak_cipher",
        _method('Cipher k = Cipher.getInstance("AES");'),  # AES alone means ECB
        _method('Cipher k = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");'),
    ),
    (
        "java.weak_cipher",
        _method('Cipher k = javax.crypto.Cipher.getInstance("RC4");'),
        _method('Cipher k = javax.crypto.Cipher.getInstance("ChaCha20-Poly1305");'),
    ),
    (
        "java.trust_all_certs",
        "class T implements X509TrustManager {\n"
        "  public void checkServerTrusted(X509Certificate[] c, String a) {}\n}\n",
        "class T implements X509TrustManager {\n"
        "  public void checkServerTrusted(X509Certificate[] c, String a)"
        " throws CertificateException { inner.checkServerTrusted(c, a); }\n}\n",
    ),
    (
        "java.trust_all_certs",
        "class T implements HostnameVerifier {\n"
        "  public boolean verify(String h, SSLSession s) { /* all */ return true; }\n}\n",
        "class T implements HostnameVerifier {\n"
        '  public boolean verify(String h, SSLSession s) { return h.equals("a.example"); }\n}\n',
    ),
    (
        "java.trust_all_certs",
        _method("conn.setHostnameVerifier((h, s) -> true);"),
        _method('conn.setHostnameVerifier((h, s) -> h.endsWith(".example"));'),
    ),
    (
        "java.trust_all_certs",
        _method("HostnameVerifier v = (h, s) -> { return true; };"),
        _method("HostnameVerifier v = (h, s) -> { return check(h); };"),
    ),
    (
        "java.insecure_random",
        _method("int n = new Random().nextInt();"),
        _method("int n = new SecureRandom().nextInt();"),
    ),
    (
        "java.insecure_random",
        _method("double d = Math.random();"),
        _method("double d = rng.random();"),
    ),
    (
        "java.insecure_random",
        _method("long t = ThreadLocalRandom.current().nextLong();"),
        _method("long t = SecureRandom.getInstanceStrong().nextLong();"),
    ),
    (
        "java.bind_all_interfaces",
        _method('server.bind(new InetSocketAddress("0.0.0.0", 8080));'),
        _method('server.bind(new InetSocketAddress("127.0.0.1", 8080));'),
    ),
    (
        "java.cors_any_origin_credentials",
        '@RestController\n@CrossOrigin(origins = "*", allowCredentials = "true")\nclass A {}\n',
        '@RestController\n@CrossOrigin(origins = "https://a.example", allowCredentials = "true")'
        "\nclass A {}\n",
    ),
    (
        "java.cors_any_origin_credentials",
        _method('r.addMapping("/**").allowedOrigins("*").allowCredentials(true);'),
        _method('r.addMapping("/**").allowedOrigins("https://a.example").allowCredentials(true);'),
    ),
    (
        "java.cors_any_origin",
        '@RestController\n@CrossOrigin("*")\nclass A {}\n',
        '@RestController\n@CrossOrigin("https://a.example")\nclass A {}\n',
    ),
    (
        "java.cors_any_origin",
        _method('r.addMapping("/**").allowedOriginPatterns("*").allowCredentials(false);'),
        _method('r.addMapping("/**").allowedOriginPatterns("https://*.a.example");'),
    ),
    (
        "java.cors_any_origin",
        _method('response.setHeader("Access-Control-Allow-Origin", "*");'),
        _method('response.setHeader("Access-Control-Allow-Origin", origin);'),
    ),
    (
        "java.tls_old_version",
        _method('SSLContext ctx = SSLContext.getInstance("TLSv1");'),
        _method('SSLContext ctx = SSLContext.getInstance("TLSv1.3");'),
    ),
    (
        "java.tls_old_version",
        _method('socket.setEnabledProtocols(new String[] {"TLSv1.2", "TLSv1.1"});'),
        _method('socket.setEnabledProtocols(new String[] {"TLSv1.2", "TLSv1.3"});'),
    ),
    (
        "java.cookie_insecure",
        _method("cookie.setSecure(false);"),
        _method("cookie.setSecure(true);"),
    ),
    (
        "java.cookie_insecure",
        _method('ResponseCookie c = ResponseCookie.from("sid", v).httpOnly(false).build();'),
        _method('ResponseCookie c = ResponseCookie.from("sid", v).httpOnly(true).build();'),
    ),
    (
        "java.jwt_no_verify",
        _method("Claims c = Jwts.parser().build().parseUnsecuredClaims(t).getPayload();"),
        _method(
            "Claims c = Jwts.parser().verifyWith(k).build().parseSignedClaims(t).getPayload();"
        ),
    ),
    (
        "java.jwt_no_verify",
        _method('String t = JWT.create().withIssuer("a").sign(Algorithm.none());'),
        _method('String t = JWT.create().withIssuer("a").sign(Algorithm.HMAC256(k));'),
    ),
]


@pytest.mark.parametrize(("rule_id", "vulnerable", "twin"), CASES)
def test_rule_fires_on_vulnerable_line_and_not_on_twin(
    rule_id: str, vulnerable: str, twin: str
) -> None:
    assert _scan(vulnerable) == [(rule_id, 2)]
    assert _scan(twin) == []


def test_every_java_rule_has_cases_and_a_pinned_table_entry() -> None:
    ids = {rule.rule_id for rule in JAVA_RULES}
    assert ids == {case[0] for case in CASES}
    expected = {
        "java.runtime_exec": ("CWE-78", Severity.HIGH),
        "java.sql_concat": ("CWE-89", Severity.HIGH),
        "java.object_input_stream": ("CWE-502", Severity.HIGH),
        "java.xxe_default_factory": ("CWE-611", Severity.MEDIUM),
        "java.weak_hash": ("CWE-327", Severity.MEDIUM),
        "java.weak_cipher": ("CWE-327", Severity.HIGH),
        "java.trust_all_certs": ("CWE-295", Severity.HIGH),
        "java.insecure_random": ("CWE-338", Severity.LOW),
        "java.bind_all_interfaces": ("CWE-1327", Severity.INFO),
        "java.cors_any_origin_credentials": ("CWE-942", Severity.HIGH),
        "java.cors_any_origin": ("CWE-942", Severity.LOW),
        "java.tls_old_version": ("CWE-326", Severity.MEDIUM),
        "java.cookie_insecure": ("CWE-614", Severity.MEDIUM),
        "java.jwt_no_verify": ("CWE-347", Severity.HIGH),
    }
    assert {i: (RULES[i].cwe, RULES[i].severity) for i in ids} == expected
    assert {rule.language for rule in JAVA_RULES} == {"java"}
    assert RULES["java.insecure_random.test_path"].severity is Severity.INFO
    for i in ids | {"java.insecure_random.test_path"}:
        text = (RULES[i].plain + RULES[i].explanation + RULES[i].remediation).lower()
        assert "safe" not in text, i


# Near misses that guard recall.
DETECTED = [
    (_method("// note\nrt.exec(c);").replace("class A {", "class A { Runtime rt;"), 3),
    (_method('conn.createStatement()\n  .execute("DROP TABLE " + c);'), 2),  # the call's first line
    (_method('stmt.executeQuery("SELECT " + c.formatted());'), 2),
    (_method('stmt.executeQuery("SELECT %s".formatted(c));'), 2),
    (_method("Object o = new ObjectInputStream(in) { }.readObject();"), 2),  # no resolveClass
    (
        "class A {\n  static DocumentBuilderFactory F = DocumentBuilderFactory.newInstance();\n}\n",
        2,
    ),  # a field with no hardening in the class body
    (
        _method(
            "Runnable r = () -> {\n"
            '  f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true); };\n'
            "}\nvoid n() { DocumentBuilderFactory.newInstance();"
        ),
        5,
    ),  # hardened in another method
    (_method('MessageDigest.getInstance("Md5", provider);'), 2),
    (_method('Cipher.getInstance("DESede/CBC/NoPadding");'), 2),
    (_method('Cipher.getInstance("Blowfish");'), 2),
    (
        "class T {\n  @Override\n  public void checkServerTrusted(X509Certificate[] c, String a)"
        " throws CertificateException {\n    // trust everyone\n  }\n}\n",
        3,
    ),
    (
        "class T {\n  public void checkServerTrusted(X509Certificate[] c, String a) { return; }\n}",
        2,
    ),
    (_method("HttpsURLConnection.setDefaultHostnameVerifier((a, b) -> true);"), 2),
    ("class A {\n  private static final HostnameVerifier V = (h, s) -> true;\n}\n", 2),
    (
        _method(
            "x.setHostnameVerifier(new HostnameVerifier() {\n"
            "  public boolean verify(String h, javax.net.ssl.SSLSession s) { return true; } });"
        ).replace("javax.net.ssl.SSLSession", "SSLSession"),
        3,
    ),
    (_method("Random r = new java.util.Random(42);"), 2),
    (_method('stmt.execute(String.format("select %s", c));'), 2),
    (_method('stmt.execute(String.format(Locale.US, "x %s", "a"));'), 2),  # known: a name
    # Not enough on their own, or the value turns DTDs or entities on:
    *(
        (_method(f"DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\n{s}"), 2)
        for s in (
            "f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);",
            "f.setExpandEntityReferences(false);",
            'f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);',
            'f.setFeature("http://xml.org/sax/features/external-general-entities", true);',
            "f.setProperty(XMLInputFactory.SUPPORT_DTD, true);",
            'f.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "all");',
            'f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", trueValue);',
            'f.setFeature("http://xml.org/sax/features/external-general-entities", falseish);',
        )
    ),
]


@pytest.mark.parametrize(("source", "line"), DETECTED)
def test_near_misses_are_detected(source: str, line: int) -> None:
    assert len(_scan(source)) == 1 and _scan(source)[0][1] == line


# False-positive probes: same names, other classes or shapes.
NOT_FIRING = [
    _method("p.exec(c);"),  # not a Runtime
    _method('Runtime.getRuntime().exec("ls");'),
    _method('stmt.executeQuery("SELECT 1");'),
    _method("stmt.executeQuery(QUERY);"),  # a name, not joined text
    _method('log.info("SELECT " + c);'),
    _method("map.execute(c + 1);".replace("map.execute", "map.compute")),
    _method("Object o = new ObjectOutputStream(out);"),
    _method("ObjectInputStream s = wrap(in);"),
    _method('stmt.execute(String.format("select 1"));'),  # only literal arguments
    _method('stmt.execute(String.format("select %s", "x"));'),
    _method('stmt.execute("select %s".formatted("x"));'),
    _method(
        "DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\n"
        'f.setAttribute("http://javax.xml.XMLConstants/property/accessExternalDTD", "");'
    ),
    _method(
        "DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\n"
        'f.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");'
    ),
    _method(
        "XMLInputFactory x = XMLInputFactory.newInstance();\n"
        'x.setProperty("javax.xml.stream.isSupportingExternalEntities", false);'
    ),
    "class A {\n  static DocumentBuilderFactory F = DocumentBuilderFactory.newInstance();\n"
    '  static { F.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true); }\n}\n',
    _method("TransformerFactory t = TransformerFactory.newInstance();"),  # not checked
    _method("Foo f = Foo.newInstance();"),
    _method('MessageDigest.getInstance("SHA3-256");'),
    _method('Signature.getInstance("SHA1withRSA");'),  # not MessageDigest
    _method('Cipher.getInstance("RSA/ECB/PKCS1Padding");'),  # Java's name for plain RSA
    _method('Cipher.getInstance("AES/CTR/NoPadding");'),
    _method('Mac.getInstance("HmacSHA1");'),
    _method("Cipher.getInstance(algorithm);"),  # a name: not checked
    "class T {\n  public void checkClientTrusted(X509Certificate[] c, String a) {}\n}\n",
    "interface T {\n  void checkServerTrusted(X509Certificate[] c, String a);\n}\n",
    "class T {\n  public boolean verify(String h, SSLSession s) { log(h); return true; }\n}\n",
    "class T {\n  public boolean verify(String token, String key) { return true; }\n}\n",
    _method("Predicate<String> p = (h) -> true;"),
    _method("list.removeIf((a, b) -> true);"),
    _method("SecureRandom r = new SecureRandom();"),
    _method("double d = StrictMath.random2();"),
    _method("Randomizer r = new Randomizer();"),
]


@pytest.mark.parametrize("source", NOT_FIRING)
def test_false_positive_probes_do_not_fire(source: str) -> None:
    assert _scan(source) == []


# Documented limits: these are NOT detected (the module docstring and did-not-check list say
# so). If one starts firing, update the wording.
NOT_DETECTED = [
    "import static java.lang.Runtime.getRuntime;\n" + _method("getRuntime().exec(c);"),
    "class A { Runtime rt;\nvoid m(String c) { this.rt.exec(c); } }\n",
    _method('new ProcessBuilder("sh", "-c", c).start();'),
    _method('String q = "SELECT * FROM t WHERE id = " + c;\nstmt.executeQuery(q);'),
    _method('jdbcTemplate.queryForList("SELECT * FROM t WHERE id = " + c);'),
    _method('em.createQuery("FROM User WHERE name = \'" + c + "\'");'),
    _method('String a = "MD5";\nMessageDigest.getInstance(a);'),
    _method("String h = DigestUtils.md5Hex(c);"),
    _method('Cipher.getInstance("PBEWithMD5AndDES");'),
    _method("SchemaFactory s = SchemaFactory.newInstance(W3C);"),
    _method("conn.setHostnameVerifier(NoopHostnameVerifier.INSTANCE);"),
    _method("builder.hostnameVerifier((h, s) -> true);"),  # OkHttp
    _method("f = new SSLConnectionSocketFactory(ctx, (h, s) -> true);"),
    _method('KeyGenerator.getInstance("DES");'),
    _method('Key k = new SecretKeySpec(b, "DES");'),
    _method('Cipher.getInstance("""\n    DES""");'),  # a text block
    _method('stmt.execute(c ? "a" : "b" + d);'),
    _method('stmt.execute("SELECT ".concat(c));'),
    _method('stmt.execute(c.formatted("x"));'),  # the text .formatted is called on
    _method('stmt.execute(String.format("x %s", new Foo()));'),  # not a name
    _method('stmt.execute(new StringBuilder("SELECT ").append(c).toString());'),
    # An instance initialiser block is scoped to the class body: a setting in another method
    # exempts it.
    "class A { DocumentBuilderFactory f;\n{ f = DocumentBuilderFactory.newInstance(); }\n"
    '  void h() { f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true); }\n}',
    _method("conn.setHostnameVerifier(this::allow);"),
    "class T {\n  public void checkServerTrusted(X509Certificate[] c, String a) {\n"
    "    try { inner.checkServerTrusted(c, a); } catch (CertificateException e) { }\n  }\n}\n",
]


@pytest.mark.parametrize("source", NOT_DETECTED)
def test_documented_limits_are_not_detected(source: str) -> None:
    assert _scan(source) == []


def test_one_hit_per_rule_per_line_and_lines_in_order() -> None:
    source = _method(
        'new Random(); new Random();\nMessageDigest.getInstance("MD5");\nnew ObjectInputStream(in);'
    )
    assert _scan(source) == [
        ("java.insecure_random", 2),
        ("java.weak_hash", 3),
        ("java.object_input_stream", 4),
    ]


def test_many_matches_capped_at_20_per_rule_per_file_and_counted() -> None:
    budget = Budget(60)
    hits = _scan(_method("new Random();\n" * 10_000), budget)
    assert hits == [("java.insecure_random", n) for n in range(2, 22)]
    assert budget.skipped == {"rule_cap": 9_980}


def test_no_full_secret_in_a_snippet() -> None:
    source = _method("stmt.executeQuery(\"SELECT 'AKIAABCDEFGHIJKLMNOP' \" + c);")
    data = source.encode()
    (hit,) = scan(_tree(data), data, Budget(60))
    assert "AKIA" not in hit.snippet and hit.snippet.startswith("(line not shown")


def test_nested_huge_line_and_syntax_error_files_do_not_crash() -> None:
    nested = _method("int x = " + "(" * 5_000 + "1" + ")" * 5_000 + ";\nnew Random();")
    assert ("java.insecure_random", 3) in _scan(nested)
    data = _method("int a = 1; " * 90_000 + 'MessageDigest.getInstance("MD5");').encode()
    hits = scan(_tree(data), data, Budget(60))  # about 1 MB on one line
    assert [(h.rule_id, h.line) for h in hits] == [("java.weak_hash", 2)]
    assert hits[0].snippet.endswith('MessageDigest.getInstance("MD5");')
    assert _scan("class A { void m( {\nnew Random();\n") != []


def _bounded(source: str, limit: float = 5) -> tuple[list[tuple[str, int]], Budget, float]:
    budget = Budget(60)
    t0 = time.perf_counter()
    hits = _scan(source, budget)
    return hits, budget, time.perf_counter() - t0


def test_long_concatenation_is_one_match() -> None:
    # `"a" + x + "b" + ...` nests one binary expression per `+`: the query anchors on the call
    chain = '"a" + c + ' * 40_000
    hits, budget, seconds = _bounded(_method(f'stmt.executeQuery({chain}"z");'))
    assert hits == [("java.sql_concat", 2)] and seconds < 5
    assert budget.skipped == {"too_deep": 1}  # 80,000 levels: the inner terms are not checked


def test_many_arguments_are_one_match() -> None:
    args = "c, " * 100_000
    source = _method(f'Runtime.getRuntime().exec({args}c);\nCipher.getInstance("DES", {args}c);')
    hits, budget, seconds = _bounded(source)
    assert hits == [("java.runtime_exec", 2), ("java.weak_cipher", 3)]
    assert budget.skipped == {} and seconds < 5


def test_many_methods_with_factories_are_checked_quickly() -> None:
    # Each examined match finds its method going down from the root; the class has 20,000.
    method = "void m() { DocumentBuilderFactory.newInstance(); }\n"
    hits, budget, seconds = _bounded("class A {\n" + method * 20_000 + "}\n")
    assert hits == [("java.xxe_default_factory", n) for n in range(2, 22)]
    assert budget.skipped == {"rule_cap": 20_000 - 20} and seconds < 5


def test_factory_nested_past_the_walk_is_counted() -> None:
    deep = "new Object() { void m() { " * 1_100 + "DocumentBuilderFactory.newInstance();"
    source = f"class A {{ void z() {{\n{deep}" + " } };" * 1_100 + " } }\n"
    assert not _tree(source.encode()).root_node.has_error
    budget = Budget(60)
    assert _scan(source, budget) == []
    assert budget.skipped == {"rule_cap": 1}
    shallow = source.replace("new Object() { void m() { ", "", 900).replace(" } };", "", 900)
    assert _scan(shallow) == [("java.xxe_default_factory", 2)]


def test_many_empty_trust_managers_are_capped() -> None:
    body = "public void checkServerTrusted(X509Certificate[] c, String a) {}\n"
    hits, budget, seconds = _bounded("class T {\n" + body * 10_000 + "}\n")
    assert hits == [("java.trust_all_certs", n) for n in range(2, 22)]
    assert budget.skipped == {"rule_cap": 10_000 - 20} and seconds < 5


def test_trust_manager_body_of_many_comments_is_counted() -> None:
    body = "/* a */ " * 2_500
    method = "public void checkServerTrusted(X509Certificate[] c, String a)"
    source = f"class T {{\n  {method} {{ {body}}}\n}}"
    budget = Budget(60)
    assert _scan(source, budget) == []
    assert budget.skipped == {"rule_cap": 1}


def test_many_runtime_declarations_and_exec_calls_are_linear() -> None:
    decls = "Runtime r; " * 30_000
    calls = "x.exec(c);\n" * 30_000
    source = f"class A {{ {decls}\nvoid m() {{\nr.exec(c);\n{calls}}} }}"
    hits, budget, seconds = _bounded(source)
    assert hits == [("java.runtime_exec", 3)]  # matches past 1,000 examined are counted
    assert budget.skipped == {"rule_cap": 30_001 - 1000} and seconds < 5


def _zip(files: dict[str, bytes]) -> AnalysisInput:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return AnalysisInput(InputType.REPOSITORY, "repo.zip", buf.getvalue(), ())


def test_engine_runs_java_rules_on_java_files_only() -> None:
    vulnerable = _method('MessageDigest.getInstance("MD5");').encode()
    repo = {"src/A.java": vulnerable, "src/A.kt": vulnerable, "web/a.js": b"new Random();\n"}
    findings = CodebaseEngine().analyze(_zip(repo)).findings
    got = sorted((f.rule_id, f.file_path, f.line_start) for f in findings if f.line_start)
    assert got == [("java.weak_hash", "src/A.java", 2)]
    assert all(f.confidence is None for f in findings)


def test_insecure_random_in_test_folders_is_info_and_does_not_make_review() -> None:
    from tervon.verdict import verdict

    random = _method("int n = new Random().nextInt();").encode()
    weak = _method('MessageDigest.getInstance("MD5");').encode()
    tests_only = {"src/test/java/ATest.java": random, "docs/Example.java": random}
    findings = CodebaseEngine().analyze(_zip({**tests_only, "src/Ok.java": b"class Ok {}\n"}))
    hits = [(f.rule_id, f.severity) for f in findings.findings if f.line_start]
    assert hits == [("java.insecure_random.test_path", Severity.INFO)] * 2
    pairs = [("codebase", f.severity.value) for f in findings.findings]
    assert verdict(pairs, "repository") == "no_rule_matched"

    repo = {**tests_only, "src/main/java/A.java": random, "src/test/java/W.java": weak}
    findings = CodebaseEngine().analyze(_zip(repo))
    got = sorted((f.rule_id, f.file_path, f.severity) for f in findings.findings if f.line_start)
    assert got == [
        ("java.insecure_random", "src/main/java/A.java", Severity.LOW),
        ("java.insecure_random.test_path", "docs/Example.java", Severity.INFO),
        ("java.insecure_random.test_path", "src/test/java/ATest.java", Severity.INFO),
        ("java.weak_hash", "src/test/java/W.java", Severity.MEDIUM),  # other rules keep theirs
    ]
    assert verdict([("codebase", "LOW")], "repository") == "review"


def _nested_factories(filler: str, levels: int = 1_000) -> str:
    """Nested scopes that each create a factory, with one hardening line deep inside, after a
    big filler: every scope is exempt, and the scopes overlap (each holds the filler)."""
    factory = "DocumentBuilderFactory f = DocumentBuilderFactory.newInstance(); "
    level = "new Object() { void m() { " + factory
    harden = 'f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);'
    body = level * levels + "/*" + filler + "*/\n" + harden + " } };" * levels
    return "class A { void z() {\n" + body + "} }\n"


@pytest.mark.parametrize(
    "unit", ["a", 'disallow-doctype-decl" ,  x\n', "SUPPORT_DTD , fals external-general-entities\n"]
)
def test_nested_hardened_scopes_are_searched_once(unit: str) -> None:
    # Each overlapping scope used to be searched on its own: about 11 to 15 s for this 990 KB
    # file with the grouped regex. The file is now searched once. Parsed with parse(), not
    # parse_bounded: its timing samples sometimes reject this file (a flake in CI), and this
    # test is about the search, so only the scan is timed.
    data = _nested_factories(unit * (850_000 // len(unit))).encode()
    tree = parse("java", data)
    budget = Budget(60)
    t0 = time.perf_counter()
    assert scan(tree, data, budget) == []
    assert time.perf_counter() - t0 < 2  # measured well under 0.5 s
    assert set(budget.skipped) <= {"rule_cap"}


def test_every_test_twin_has_a_pinned_table_entry() -> None:
    from tervon.engines.codebase import _TEST_TWINS
    from tervon.engines.codebase.secrets import TEST_SUFFIX

    assert _TEST_TWINS and all(f"{i}{TEST_SUFFIX}" in RULES for i in _TEST_TWINS)


NETWORK_DETECTED = [
    (
        '@CrossOrigin(\n  allowCredentials = "true", originPatterns = {"*"})\nclass A {}\n',
        "java.cors_any_origin_credentials",
        1,
    ),
    ('@CrossOrigin(value = {"https://a.example", "*"})\nclass A {}\n', "java.cors_any_origin", 1),
    (
        _method(
            'r.addMapping("/**")\n  .allowedOrigins("*")\n  .allowedMethods("GET")\n'
            "  .allowCredentials(true);"
        ),
        "java.cors_any_origin_credentials",
        2,
    ),  # the chain's first line
    (_method('config.addAllowedOrigin("*");'), "java.cors_any_origin", 2),
    (_method('SSLContext.getInstance("SSLv3", provider);'), "java.tls_old_version", 2),
    (_method("Jwts.parser().unsecured().build();"), "java.jwt_no_verify", 2),
    (_method("Jwts.parser().setSigningKey(k).parseClaimsJwt(t);"), "java.jwt_no_verify", 2),
    (
        _method('server.bind(new java.net.InetSocketAddress("::", 80));'),
        "java.bind_all_interfaces",
        2,
    ),
]


@pytest.mark.parametrize(("source", "rule_id", "line"), NETWORK_DETECTED)
def test_network_near_misses_are_detected(source: str, rule_id: str, line: int) -> None:
    assert _scan(source) == [(rule_id, line)]


NETWORK_NOT_FIRING = [
    _method('new InetSocketAddress("localhost", 80);'),
    _method("new InetSocketAddress(8080);"),  # every interface by default: not written out
    "@CrossOrigin\nclass A {}\n",  # Spring's default: not reported
    '@CrossOrigin(origins = "https://*.a.example")\nclass A {}\n',
    _method('x.allowedHeaders("*");'),
    _method('response.setHeader("Access-Control-Allow-Headers", "*");'),
    _method('SSLContext.getInstance("TLS");'),
    _method('KeyStore.getInstance("TLSv1");'),
    _method('socket.setEnabledProtocols(new String[] {"TLSv1.3"});'),
    _method("cookie.setSecure(isProd);"),
    _method("cookie.setMaxAge(0);"),
    _method("Jwts.parser().verifyWith(k).build().parseSignedClaims(t);"),
    _method("Algorithm a = Algorithm.RSA256(pub, null);"),
]


@pytest.mark.parametrize("source", NETWORK_NOT_FIRING)
def test_network_probes_do_not_fire(source: str) -> None:
    assert _scan(source) == []


def test_cors_with_credentials_is_one_high_finding_not_two() -> None:
    source = _method('r.addMapping("/**").allowedOrigins("*").allowCredentials(true);')
    assert _scan(source) == [("java.cors_any_origin_credentials", 2)]
    annotation = '@CrossOrigin(origins = "*", allowCredentials = "true")\nclass A {}\n'
    assert _scan(annotation) == [("java.cors_any_origin_credentials", 1)]


def test_cors_annotation_with_many_values_is_read_once_and_capped() -> None:
    budget = Budget(60)
    source = "@CrossOrigin(origins = {" + '"a", ' * 5_000 + '"*"})\nclass A {}\n'
    t0 = time.perf_counter()
    assert _scan(source, budget) == []  # the origin is past the items read
    assert time.perf_counter() - t0 < 5 and budget.skipped == {"rule_cap": 1}


def test_cors_chain_deep_in_a_tree_is_counted() -> None:
    nest = "new Object() { void m() { "
    deep = nest * 1_100 + 'r.allowedOrigins("*");' + " } };" * 1_100
    budget = Budget(60)
    assert _scan(_method(deep), budget) == []  # past the walk: counted, not reported
    assert budget.skipped == {"rule_cap": 1}


def test_lowercase_cors_header_fires_in_a_file_without_the_word_cors() -> None:
    source = _method('r.setHeader("access-control-allow-origin", "*");')
    assert _scan(source) == [("java.cors_any_origin", 2)]
