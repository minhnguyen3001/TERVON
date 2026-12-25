"""Ruby pattern rules: each vulnerable snippet fires on its line, its safe-shaped twin does not,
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
from tervon.engines.codebase.lang_ruby import RULES as RUBY_RULES
from tervon.engines.codebase.lang_ruby import scan
from tervon.engines.codebase.parsers import parse_bounded
from tervon.engines.codebase.rules import RULES
from tervon.intake.types import InputType


def _tree(data: bytes) -> tree_sitter.Tree:
    tree = parse_bounded("ruby", data, 3.0, lambda: False)  # as the engine parses
    assert tree is not None
    return tree


def _scan(source: str, budget: Budget | None = None) -> list[tuple[str, int]]:
    data = source.encode()
    hits = scan(_tree(data), data, budget or Budget(60))
    return [(h.rule_id, h.line) for h in hits]


def _rb(body: str) -> str:
    """A file whose `body` (one or more lines) starts on line 3, inside a method."""
    return f"class Handler\n  def handle(params, conn, http)\n{body}\n  end\nend\n"


# (rule id, vulnerable code, its safe-shaped twin); the vulnerable line is line 3.
CASES = [
    ("rb.eval", _rb("eval(params[:code])"), _rb("eval('1 + 1')")),
    ("rb.eval", _rb('obj.instance_eval "@#{name}"'), _rb("obj.instance_eval { @name }")),
    ("rb.eval", _rb("Foo.class_eval(src)"), _rb("Foo.class_eval(&blk)")),
    ("rb.shell_interpolation", _rb('system("ls #{dir}")'), _rb("system('ls', dir)")),
    ("rb.shell_interpolation", _rb("out = `ls #{dir}`"), _rb("out = `ls -l`")),
    ("rb.shell_interpolation", _rb("out = %x(ping -c 1 #{host})"), _rb("out = %x(uptime)")),
    (
        "rb.shell_interpolation",
        _rb('out, st = Open3.capture2("git log " + ref)'),
        _rb("out, st = Open3.capture2('git', 'log', ref)"),
    ),
    ("rb.shell_interpolation", _rb('exec "rm -rf #{path}"'), _rb('conn.exec "SELECT 1"')),
    (
        "rb.shell_interpolation",
        _rb('IO.popen("grep #{q} log.txt")'),
        _rb("IO.popen(['grep', q, 'log.txt'])"),
    ),
    (
        "rb.shell_interpolation",
        _rb('pid = Process.spawn({"A" => "1"}, "make #{target}")'),
        _rb('pid = Process.spawn({"A" => "1"}, "make", target)'),
    ),
    ("rb.marshal_load", _rb("obj = Marshal.load(cookies[:data])"), _rb("obj = JSON.parse(d)")),
    (
        "rb.marshal_load",
        _rb("obj = Marshal.restore(Base64.decode64(s))"),
        _rb("copy = Marshal.load(Marshal.dump(obj))"),  # a deep copy
    ),
    (
        "rb.yaml_unsafe_load",
        _rb("cfg = YAML.unsafe_load(params[:y])"),
        _rb("cfg = YAML.safe_load(params[:y])"),
    ),
    (
        "rb.yaml_unsafe_load",
        _rb("cfg = Psych.unsafe_load(body)"),
        _rb("cfg = Psych.load(body)"),  # safe by default since Psych 4 (Ruby 3.1)
    ),
    (
        "rb.yaml_unsafe_load",
        _rb("cfg = YAML.unsafe_load(File.read(path))"),
        _rb("cfg = YAML.unsafe_load('a: 1')"),
    ),
    (
        "rb.sql_interpolation",
        _rb("User.where(\"name = '#{params[:name]}'\")"),
        _rb('User.where("name = ?", params[:name])'),
    ),
    (
        "rb.sql_interpolation",
        _rb('User.find_by_sql("SELECT * FROM users WHERE id = " + id)'),
        _rb("User.find_by_sql(['SELECT * FROM users WHERE id = ?', id])"),
    ),
    (
        "rb.sql_interpolation",
        _rb('scope.order("#{params[:sort]} DESC")'),
        _rb("scope.order(created_at: :desc)"),
    ),
    (
        "rb.sql_interpolation",
        _rb('ActiveRecord::Base.connection.execute("DELETE FROM t WHERE id = #{id}")'),
        _rb("ActiveRecord::Base.connection.execute('DELETE FROM t WHERE id = 1')"),
    ),
    (
        "rb.sql_interpolation",
        _rb("rows = conn.exec(\"SELECT * FROM t WHERE a = '#{a}'\")"),
        _rb("rows = conn.exec_params('SELECT * FROM t WHERE a = $1', [a])"),
    ),
    (
        "rb.sql_interpolation",
        _rb('User.where.not("role = #{role}")'),
        _rb("User.where.not(role: role)"),
    ),
    (
        "rb.tls_verify_off",
        _rb("http.verify_mode = OpenSSL::SSL::VERIFY_NONE"),
        _rb("http.verify_mode = OpenSSL::SSL::VERIFY_PEER"),
    ),
    (
        "rb.tls_verify_off",
        _rb("Net::HTTP.start(h, p, use_ssl: true, verify_mode: OpenSSL::SSL::VERIFY_NONE)"),
        _rb("Net::HTTP.start(h, p, use_ssl: true, verify_mode: OpenSSL::SSL::VERIFY_PEER)"),
    ),
    (
        "rb.tls_verify_off",
        _rb("c = Faraday.new(url, ssl: { verify: false })"),
        _rb("c = Faraday.new(url, ssl: { verify: true })"),
    ),
    (
        "rb.tls_verify_off",
        _rb("HTTParty.get(url, :verify => false)"),
        _rb("HTTParty.get(url, :verify => true)"),
    ),
    (
        "rb.tls_verify_off",
        _rb("Excon.defaults[:ssl_verify_peer] = false"),
        _rb("Excon.defaults[:ssl_verify_peer] = true"),
    ),
    (
        "rb.weak_hash",
        _rb("h = Digest::MD5.hexdigest(body)"),
        _rb("h = Digest::SHA256.hexdigest(b)"),
    ),
    ("rb.weak_hash", _rb("d = OpenSSL::Digest::SHA1.new"), _rb("d = OpenSSL::Digest::SHA256.new")),
    (
        "rb.weak_hash",
        _rb("d = OpenSSL::Digest.new('md5')"),
        _rb("d = OpenSSL::Digest.new('sha256')"),
    ),
    (
        "rb.cors_any_origin",
        _rb("    origins '*'"),
        _rb("    origins 'https://a.example'"),
    ),
    (
        "rb.cors_any_origin",
        _rb("headers['Access-Control-Allow-Origin'] = '*'"),
        _rb("headers['Access-Control-Allow-Origin'] = ORIGIN"),
    ),
    (
        "rb.cors_any_origin",
        _rb("response.set_header('Access-Control-Allow-Origin', '*')"),
        _rb("response.set_header('Content-Type', '*')"),
    ),
    (
        "rb.cors_any_origin",
        _rb("headers 'Access-Control-Allow-Origin' => '*'"),
        _rb("headers 'Access-Control-Allow-Methods' => '*'"),
    ),
    (
        "rb.cors_any_origin_credentials",
        _rb("origins '*'\nresource '*', headers: :any, credentials: true"),
        _rb("origins 'https://a.example'\nresource '*', headers: :any, credentials: true"),
    ),
    (
        "rb.cookie_insecure",
        _rb("cookies[:sid] = { value: token, secure: false }"),
        _rb("cookies[:sid] = { value: token, secure: true, httponly: true }"),
    ),
    (
        "rb.cookie_insecure",
        _rb("response.set_cookie('sid', value: t, :httponly => false)"),
        _rb("response.set_cookie('sid', value: t, :httponly => true)"),
    ),
    (
        "rb.cookie_insecure",
        _rb("Rails.application.config.session_store :cookie_store, key: '_a', secure: false"),
        _rb("Rails.application.config.session_store :cookie_store, key: '_a', secure: true"),
    ),
    (
        "rb.tls_old_version",
        _rb("ctx.ssl_version = :TLSv1"),
        _rb("ctx.ssl_version = :TLSv1_2"),
    ),
    (
        "rb.tls_old_version",
        _rb("ctx.min_version = OpenSSL::SSL::TLS1_1_VERSION"),
        _rb("ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION"),
    ),
    (
        "rb.tls_old_version",
        _rb("Net::HTTP.start(h, p, use_ssl: true, ssl_version: :SSLv3)"),
        _rb("Net::HTTP.start(h, p, use_ssl: true, min_version: :TLS1_2)"),
    ),
    (
        "rb.tls_old_version",
        _rb("ctx = OpenSSL::SSL::SSLContext.new(:TLSv1_1)"),
        _rb("ctx = OpenSSL::SSL::SSLContext.new"),
    ),
    (
        "rb.weak_cipher",
        _rb("c = OpenSSL::Cipher.new('des-ede3-cbc')"),
        _rb("c = OpenSSL::Cipher.new('aes-256-gcm')"),
    ),
    (
        "rb.weak_cipher",
        _rb("c = OpenSSL::Cipher.new('AES-128-ECB')"),
        _rb("c = OpenSSL::Cipher.new('AES-128-CBC')"),
    ),
    (
        "rb.weak_cipher",
        _rb("c = OpenSSL::Cipher::AES.new(128, :ECB)"),
        _rb("c = OpenSSL::Cipher::AES.new(128, :GCM)"),
    ),
    ("rb.weak_cipher", _rb("c = OpenSSL::Cipher::RC4.new"), _rb("c = OpenSSL::Cipher::AES256.new")),
    ("rb.bind_all_interfaces", _rb("set :bind, '0.0.0.0'"), _rb("set :bind, '127.0.0.1'")),
    (
        "rb.bind_all_interfaces",
        _rb("bind 'tcp://0.0.0.0:9292'"),
        _rb("bind 'tcp://127.0.0.1:9292'"),
    ),
    (
        "rb.bind_all_interfaces",
        _rb("server = TCPServer.new('0.0.0.0', 8080)"),
        _rb("server = TCPServer.new('127.0.0.1', 8080)"),
    ),
    (
        "rb.bind_all_interfaces",
        _rb("Rack::Handler::WEBrick.run(app, Host: '::', Port: 80)"),
        _rb("Rack::Handler::WEBrick.run(app, Host: 'localhost', Port: 80)"),
    ),
    (
        "rb.jwt_no_verify",
        _rb("payload = JWT.decode(token, nil, false)"),
        _rb("payload = JWT.decode(token, key, true, algorithm: 'HS256')"),
    ),
    (
        "rb.jwt_no_verify",
        _rb("payload = JWT.decode(token, nil, true, { algorithm: 'none' })"),
        _rb("payload = JWT.decode(token, key, true, { algorithms: ['RS256'] })"),
    ),
    (
        "rb.jwt_no_verify",
        _rb("t = JWT.encode(payload, nil, 'none')"),
        _rb("t = JWT.encode(payload, key, 'HS256')"),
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


def test_every_ruby_rule_has_cases_and_a_pinned_table_entry() -> None:
    ids = {rule.rule_id for rule in RUBY_RULES}
    assert ids == {case[0] for case in CASES}
    expected = {
        "rb.eval": ("CWE-95", Severity.HIGH),
        "rb.shell_interpolation": ("CWE-78", Severity.HIGH),
        "rb.marshal_load": ("CWE-502", Severity.HIGH),
        "rb.yaml_unsafe_load": ("CWE-502", Severity.HIGH),
        "rb.sql_interpolation": ("CWE-89", Severity.HIGH),
        "rb.tls_verify_off": ("CWE-295", Severity.HIGH),
        "rb.weak_hash": ("CWE-327", Severity.MEDIUM),
        "rb.cors_any_origin_credentials": ("CWE-942", Severity.HIGH),
        "rb.cors_any_origin": ("CWE-942", Severity.LOW),
        "rb.cookie_insecure": ("CWE-614", Severity.MEDIUM),
        "rb.tls_old_version": ("CWE-326", Severity.MEDIUM),
        "rb.weak_cipher": ("CWE-327", Severity.MEDIUM),
        "rb.bind_all_interfaces": ("CWE-1327", Severity.INFO),
        "rb.jwt_no_verify": ("CWE-347", Severity.HIGH),
    }
    assert {i: (RULES[i].cwe, RULES[i].severity) for i in ids} == expected
    assert {rule.language for rule in RUBY_RULES} == {"ruby"}
    assert all(rule.words for rule in RUBY_RULES)
    network = {i for i in ids if i.split(".")[1] in ("bind_all_interfaces", "tls_old_version")}
    network |= {i for i in ids if i.split(".")[1].startswith(("cors_", "cookie_"))}
    assert {i for i in ids if RULES[i].category == "network"} == network
    for i in ids:
        text = (RULES[i].plain + RULES[i].explanation + RULES[i].remediation).lower()
        assert not re.search(r"\bsafe\b", text), i


# Near misses that guard recall: (source, line).
DETECTED = [
    (_rb('system(\n"ls #{d}"\n)'), 3),  # the call's first line
    (_rb('Kernel.system "ls #{d}"'), 3),
    (_rb('exec({"A" => "1"}, "make #{target}")'), 3),  # after an environment hash
    (_rb('system("ls #{d}", exception: true)'), 3),
    (_rb('ok = system("tar xf %s" % file)'), 3),
    (_rb("out = `#{cmd}`"), 3),
    (_rb('Open3.popen3("convert #{src} out.png") { |i, o, e, t| t.value }'), 3),
    (_rb("eval(File.read(path))"), 3),
    (_rb("Kernel.eval(x)"), 3),
    (_rb("binding.eval(x)"), 3),
    (_rb("TOPLEVEL_BINDING.eval(x)"), 3),
    (_rb("obj.instance_eval(src)"), 3),  # any receiver
    (_rb("::Marshal.load(data)"), 3),
    (_rb("Marshal.load(File.binread('cache.bin'))"), 3),  # any call counts (known false positive)
    (_rb("User.find_by_sql(<<~SQL)\n  SELECT * FROM users WHERE id = #{id}\nSQL"), 3),
    (_rb("where(\"created_at > '#{since}'\")"), 3),  # inside a scope, no receiver
    (_rb('Post.joins("JOIN t ON t.id = #{tid}")'), 3),
    (_rb('Arel.sql("#{col} ASC")'), 3),
    (_rb('client.query("SELECT * FROM t WHERE a = #{@a}")'), 3),
    (_rb("RestClient::Request.execute(url: u, verify_ssl: OpenSSL::SSL::VERIFY_NONE)"), 3),
    (_rb("OpenSSL::SSL::VERIFY_PEER = OpenSSL::SSL::VERIFY_NONE"), 3),
    (_rb("conn.ssl.verify = false"), 3),  # Faraday's ssl options
    (_rb("HTTParty.get(url, verify: false)"), 3),
    (_rb("HTTParty.post('https://a.example/x', { verify: false })"), 3),
    (_rb("res = client.get(endpoint_url, verify: false)"), 3),  # a URL-like first argument
    (_rb("res = client.get(endpointUrl, verify: false)"), 3),
    (_rb("res = client.get(@uri, verify: false)"), 3),
    (_rb("res = client.get(base_url(), verify: false)"), 3),
    (_rb("c = Faraday.new(url, ssl_options: { verify: false })"), 3),
    (_rb("Net::HTTP.start(h, p, use_ssl: true, verify_mode: 0)"), 3),
    (_rb("RestClient::Request.execute(url: u, verify_ssl: false)"), 3),
    (_rb("d = OpenSSL::Digest.new('Md5')"), 3),
    (_rb("d = OpenSSL::Digest.digest('Sha1', x)"), 3),
    (_rb("h = ::Digest::SHA1.digest(x)"), 3),
    (_rb("response.headers['access-control-allow-origin'] = '*'"), 3),
    (_rb("origins 'https://a.example', '*'"), 3),
    (_rb("origins(/.*/)"), 3),
    (_rb("cookies.signed[:sid] = {\n  value: v,\n  httponly: false\n}"), 5),  # the flag's line
    (_rb("use Rack::Session::Cookie, key: 'rack', secure: false"), 3),
    (_rb("http.ssl_version = 'SSLv3'"), 3),
    (_rb("c = Faraday.new(url, ssl: { version: :TLSv1 })"), 3),
    (_rb("c = OpenSSL::Cipher.new('bf-cbc')"), 3),
    (_rb("s = UDPSocket.new\ns.bind('0.0.0.0', 53)"), 4),
    (_rb("app.run!(bind: '0.0.0.0')"), 3),
    (_rb("JWT.decode(t, nil, true, algorithms: ['none'])"), 3),
]


@pytest.mark.parametrize(("source", "line"), DETECTED)
def test_near_misses_are_detected(source: str, line: int) -> None:
    hits = _scan(source)
    assert len(hits) == 1 and hits[0][1] == line, hits


# False-positive probes: same names, other shapes, and normal Rails code.
NOT_FIRING = [
    _rb('User.where("name = ? AND role = ?", name, role)'),
    _rb("User.where(name: name).order(:created_at).limit(10)"),
    _rb('User.where("created_at > ?", 7.days.ago).order("created_at DESC")'),
    _rb('User.where("x = #{MAX}")'),  # a constant is written out
    _rb("items.select { |i| i.active? }.map(&:id)"),
    _rb('ActiveRecord::Base.connection.execute("VACUUM")'),
    _rb("conn.exec(sql)"),  # built earlier: not followed
    _rb("system(cmd)"),
    _rb('system("ls", "-l", dir)'),
    _rb('x.system("ls #{d}")'),  # a method on another object
    _rb('Open3.capture2e("git", "status", chdir: dir)'),
    _rb("Marshal.dump(obj)"),
    _rb("load 'tasks/setup.rb'"),
    _rb("Config.load(params[:c])"),  # another receiver
    _rb("YAML.load('a: 1')"),
    _rb("cfg = YAML.load(params[:y])"),  # safe by default since Psych 4
    _rb("cfg = Psych.load(body)"),
    _rb("redis.eval(script, keys: [k])"),
    _rb("calc.eval(expr)"),
    _rb("YAML.load_file(Rails.root.join('config', 'app.yml'))"),
    _rb("instance_eval(&block)"),
    _rb("eval('2 + 2', binding)"),
    _rb("if mode == OpenSSL::SSL::VERIFY_NONE then warn('x') end"),
    _rb("validates :name, verify_mode: false"),
    _rb("opts = { verify: true, debug: false }"),
    _rb("opts = { verify: false, name: x }"),
    _rb("Foo.new(verify: false)"),
    _rb("form.check(input, verify: false)"),
    _rb("check(security, verify: false)"),  # url or uri only as a whole part of the name
    _rb("Foo.new(during, verify: false)"),
    _rb("foo(curl, verify: false)"),
    _rb("foo(curlyBraces, verify: false)"),
    _rb("signer.verify = false"),
    _rb("verify_ssl = false"),  # a local variable
    _rb("h = Digest::SHA256.hexdigest(x) + OpenSSL::Digest.new('SHA384').to_s"),
    _rb("origins ENV['CORS_ORIGINS']"),
    _rb("headers['X-Frame-Options'] = '*'"),
    _rb("validates :email, presence: true, uniqueness: { secure: false }"),
    _rb("cookies[:sid] = { value: v, secure: Rails.env.production? }"),
    _rb("ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION"),
    _rb("gem.version = '1.0'"),
    _rb("spec = { version: '1.0', name: 'x' }"),
    _rb("c = OpenSSL::Cipher.new(algo)"),
    _rb("c = OpenSSL::Cipher.new('chacha20-poly1305')"),
    _rb("TCPSocket.new('0.0.0.0', 80)"),
    _rb("Redis.new(url: 'redis://127.0.0.1:6379')"),
    _rb("JWT.decode(token, key, true, { algorithm: 'RS256' })"),
    _rb("JSON.decode(t, nil, false)"),
    _rb('# eval(code); system("ls #{d}"); Marshal.load(x); `ls #{d}`'),
    '=begin\nUser.where("a = #{b}")\n=end\n',
    _rb("s = 'User.where(\"a = #{b}\")'"),  # in a single-quoted string
]


@pytest.mark.parametrize("source", NOT_FIRING)
def test_false_positive_probes_do_not_fire(source: str) -> None:
    assert _scan(source) == []


# Documented limits: these are NOT detected (the module docstring and rule text say so). If one
# starts firing, update the wording.
NOT_DETECTED = [
    _rb('cmd = "ls #{d}"\nsystem(cmd)'),
    _rb('send(:system, "ls #{d}")'),
    _rb('open("|ls #{d}")'),
    _rb("cfg = YAML.load_file(params[:path])"),
    _rb("token = rand(36**8).to_s(36)"),
    _rb("sig = OpenSSL::HMAC.hexdigest('sha1', key, data)"),
    _rb("include OpenSSL::SSL\nhttp.verify_mode = VERIFY_NONE"),
    _rb("http.verify_mode = strict ? OpenSSL::SSL::VERIFY_PEER : OpenSSL::SSL::VERIFY_NONE"),
    _rb("origins { |source, env| true }"),
    _rb("cookies[:sid] = token"),  # flags left out
    _rb("q = <<~'SQL'\n  SELECT #{x}\nSQL\nUser.find_by_sql(q)"),
    _rb("User.find_by_sql(<<~SQL.squish)\n  SELECT * FROM t WHERE a = #{x}\nSQL"),
]


@pytest.mark.parametrize("source", NOT_DETECTED)
def test_documented_limits_are_not_detected(source: str) -> None:
    assert _scan(source) == []


def test_one_hit_per_rule_per_line_and_lines_in_order() -> None:
    source = _rb('system("a #{x}"); system("b #{y}")\neval(code)\nh = Digest::MD5.hexdigest(x)')
    assert _scan(source) == [
        ("rb.shell_interpolation", 3),
        ("rb.eval", 4),
        ("rb.weak_hash", 5),
    ]


def test_cors_with_credentials_is_one_high_finding_not_two() -> None:
    source = _rb(
        "response.set_header('Access-Control-Allow-Credentials', 'true')\n"
        "response.set_header('Access-Control-Allow-Origin', '*')"
    )
    assert _scan(source) == [("rb.cors_any_origin_credentials", 4)]


def test_two_heredocs_on_a_line_read_the_first_body() -> None:
    # A heredoc is read as the first body after its line (documented): the second argument's
    # body is not the one checked, and the call is checked by its first argument.
    source = _rb("User.find_by_sql(<<~A, <<~B)\n  SELECT 1\nA\n  #{x}\nB")
    assert _scan(source) == []


def test_many_matches_capped_at_20_per_rule_per_file_and_counted() -> None:
    budget = Budget(60)
    hits = _scan(_rb("eval(c)\n" * 10_000), budget)
    assert hits == [("rb.eval", n) for n in range(3, 23)]
    assert budget.skipped == {"rule_cap": 9_980}


def test_no_full_secret_in_a_snippet() -> None:
    data = _rb('system("curl -H AKIAABCDEFGHIJKLMNOP #{u}")').encode()
    (hit,) = scan(_tree(data), data, Budget(60))
    assert "AKIA" not in hit.snippet and hit.snippet.startswith("(line not shown")


def test_syntax_error_file_still_scanned() -> None:
    assert _scan(_rb("x = (\neval(c)")) != []


def _bounded(source: str) -> tuple[list[tuple[str, int]], Budget, float]:
    budget = Budget(60)
    t0 = time.perf_counter()
    hits = _scan(source, budget)
    return hits, budget, time.perf_counter() - t0


def test_long_built_arguments_are_walked_within_the_file_allowance() -> None:
    # Nested backticks each walk their own (overlapping) text; the walks share one allowance
    # per file, so 1,000 nested backticks around a long literal chain stay linear, and the
    # checks past it are counted as rule_cap, not made.
    inner = "'a' + " * 20_000 + "'a'"
    for _ in range(1_000):
        inner = "`#{" + inner + "}`"
    source = _rb(inner + "\neval(code)")
    hits, budget, seconds = _bounded(source)
    assert hits == [] and seconds < 5
    assert budget.skipped.get("rule_cap", 0) >= 1


def test_many_arguments_and_pairs_are_read_once_and_capped() -> None:
    pairs = "a: 1, " * 5_000
    many = "a, " * 100_000
    source = _rb(
        f"JWT.decode(t, k, true, {{ {pairs}algorithm: 'none' }})\nsystem(\"ls #{{d}}\", {many}a)"
    )
    hits, budget, seconds = _bounded(source)
    # The algorithm is past the pairs read (counted); system reads 3 arguments.
    assert hits == [] and seconds < 5
    assert budget.skipped == {"rule_cap": 1}


def test_cookie_flag_deep_in_nested_code_is_found_within_the_allowance() -> None:
    n = 3_000
    source = "if a\n" * n + "cookies[:s] = { value: v, secure: false }\n" + "end\n" * n
    hits, budget, seconds = _bounded(source)
    assert hits == [("rb.cookie_insecure", n + 1)] and budget.skipped == {} and seconds < 5


def test_code_nested_past_the_query_depth_is_counted() -> None:
    n = 70_000
    source = _rb("eval(a)\nx = " + "[" * n + "eval(b)" + "]" * n)
    hits, budget, seconds = _bounded(source)
    assert hits == [("rb.eval", 3)] and budget.skipped == {"too_deep": 1}
    assert seconds < 5


def test_invalid_utf8_and_crlf_files_are_scanned() -> None:
    data = b"s = '\xff\xfe'\r\neval(c)\r\n"
    assert [(h.rule_id, h.line) for h in scan(_tree(data), data, Budget(60))] == [("rb.eval", 2)]


def test_credentials_search_is_linear_on_hostile_whitespace() -> None:
    # A file with an any-origin setting is searched once for credentials set to true.
    for gap in (" ", "' ", "'\t", "] "):
        filler = "# credentials" + gap * 400_000 + "x\n"
        source = _rb("origins '*'\n" + filler)
        hits, budget, seconds = _bounded(source)
        assert hits == [("rb.cors_any_origin", 3)] and seconds < 2, (gap, seconds)


def test_heredoc_body_search_is_bounded_on_deep_code() -> None:
    n = 20_000
    source = "[" * n + "User.find_by_sql(<<~SQL)\n  SELECT #{id}\nSQL\n" + "]" * n + "\n"
    hits, budget, seconds = _bounded(source)
    assert hits == [("rb.sql_interpolation", 1)] and seconds < 5


def _zip(files: dict[str, bytes]) -> AnalysisInput:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return AnalysisInput(InputType.REPOSITORY, "repo.zip", buf.getvalue(), ())


def test_engine_runs_ruby_rules_on_ruby_files_and_counts_them() -> None:
    vulnerable = _rb("eval(code)").encode()
    repo = {n: vulnerable for n in ("a.rb", "views/b.html.erb", "c.txt")}
    findings = CodebaseEngine().analyze(_zip(repo)).findings
    assert all(f.confidence is None for f in findings)
    found = sorted((f.rule_id, f.file_path, f.line_start) for f in findings if f.line_start)
    assert found == [("rb.eval", "a.rb", 3)]  # ERB templates are not parsed
    inventory = next(f.evidence for f in findings if f.rule_id == "code.inventory")
    assert inventory == "source:ruby 1, other 2"


def test_network_literals_are_read_in_ruby_strings() -> None:
    source = _rb(
        "u = 'ftp://files.acme-corp.com/a'\nv = \"http://10.1.2.3/x\"\n"
        'w = "ftp://#{host}/a"'  # built from parts
    )
    findings = CodebaseEngine().analyze(_zip({"a.rb": source.encode()})).findings
    got = sorted((f.rule_id, f.line_start) for f in findings if f.line_start)
    assert got == [("net.cleartext_url", 3), ("net.plain_http", 4), ("net.private_ip", 4)]
