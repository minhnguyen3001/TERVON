"""JavaScript and TypeScript pattern rules: each vulnerable snippet fires on its line in both
grammars, its safe-shaped twin does not, and the near misses below pin what is (and is not)
detected. All code here is synthetic and is only parsed, never run."""

import io
import time
import zipfile

import pytest
import tree_sitter

from tervon.engines.base import AnalysisInput, Severity
from tervon.engines.codebase import CodebaseEngine
from tervon.engines.codebase.budget import Budget
from tervon.engines.codebase.lang_javascript import MAX_NAMES, scan
from tervon.engines.codebase.lang_javascript import RULES as JS_RULES
from tervon.engines.codebase.parsers import parse_bounded
from tervon.engines.codebase.rules import RULES
from tervon.intake.types import InputType

LANGUAGES = ("javascript", "typescript")


def _tree(language: str, data: bytes) -> tree_sitter.Tree:
    tree = parse_bounded(language, data, 3.0, lambda: False)  # as the engine parses
    assert tree is not None
    return tree


def _scan(language: str, source: str, budget: Budget | None = None) -> list[tuple[str, int]]:
    data = source.encode()
    hits = scan(language, _tree(language, data), data, budget or Budget(60))
    return [(h.rule_id, h.line) for h in hits]


# (rule id, vulnerable code on line 2, its safe-shaped twin on line 2); line 1 is a header.
CASES = [
    ("js.eval", "// a\neval(userInput);\n", "// a\neval('1 + 1');\n"),
    ("js.eval", "// a\nwindow.eval(`run ${code}`);\n", "// a\nwindow.eval(`1 + 1`);\n"),
    ("js.eval", "// a\nconst f = new Function('a', body);\n", "// a\nnew Function('return 1');\n"),
    ("js.eval", "// a\nFunction(src)();\n", "// a\nnew Thing(src);\n"),
    (
        "js.eval",
        "// a\nsetTimeout('tick(' + n + ')', 10);\n",
        "// a\nsetTimeout(() => tick(n), 10);\n",
    ),
    ("js.eval", "// a\nsetInterval(`poll(${id})`, 50);\n", "// a\nsetInterval(poll, 50);\n"),
    (
        "js.child_process_exec",
        "const cp = require('child_process');\ncp.exec('ls ' + dir);\n",
        "const cp = require('child_process');\ncp.exec('ls -l');\n",
    ),
    (
        "js.child_process_exec",
        "const { execSync } = require('node:child_process');\nexecSync(`git ${args}`);\n",
        "const { execFileSync } = require('child_process');\nexecFileSync('git', [args]);\n",
    ),
    (
        "js.child_process_exec",
        "import { exec } from 'child_process';\nexec(cmd);\n",
        "const re = /a/;\nre.exec(cmd);\n",
    ),
    ("js.inner_html", "// a\nel.innerHTML = name;\n", "// a\nel.textContent = name;\n"),
    ("js.inner_html", "// a\nel.outerHTML += `<b>${x}</b>`;\n", "// a\nel.innerHTML = '';\n"),
    ("js.inner_html", "// a\ndocument.write(html);\n", "// a\ndocument.write('<p>hi</p>');\n"),
    (
        "js.dangerously_set_inner_html",
        "// a\nReact.createElement('div', { dangerouslySetInnerHTML: { __html: html } });\n",
        "// a\nReact.createElement('div', { dangerouslySetInnerHTML: { __html: '<b>x</b>' } });\n",
    ),
    (
        "js.sql_concat",
        "// a\ndb.query('SELECT * FROM t WHERE id = ' + id);\n",
        "// a\ndb.query('SELECT * FROM t WHERE id = $1', [id]);\n",
    ),
    (
        "js.sql_concat",
        "// a\npool.query(`DELETE FROM t WHERE id = ${id}`);\n",
        "// a\npool.query(`SELECT 1`);\n",
    ),
    (
        "js.tls_reject_unauthorized_off",
        "// a\nhttps.request({ host, rejectUnauthorized: false });\n",
        "// a\nhttps.request({ host, rejectUnauthorized: true });\n",
    ),
    (
        "js.tls_reject_unauthorized_off",
        "// a\nprocess.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n",
        "// a\nprocess.env.NODE_TLS_REJECT_UNAUTHORIZED = '1';\n",
    ),
    (
        "js.tls_reject_unauthorized_off",
        "// a\nagent.options.rejectUnauthorized = false;\n",
        "// a\nagent.options.keepAlive = false;\n",
    ),
    (
        "js.math_random_secret",
        "function makeToken() {\n  return Math.random().toString(36);\n}\n",
        "function shuffle() {\n  return Math.random().toString(36);\n}\n",
    ),
    (
        "js.math_random_secret",
        "const resetPassword = () =>\n  Math.random();\n",
        "const resetPassword = () =>\n  crypto.randomUUID();\n",
    ),
    (
        "js.weak_hash",
        "const crypto = require('crypto');\ncrypto.createHash('md5').update(d);\n",
        "const crypto = require('crypto');\ncrypto.createHash('sha256').update(d);\n",
    ),
    (
        "js.weak_hash",
        "import { createHash } from 'crypto';\ncreateHash('SHA1');\n",
        "import { createHash } from 'crypto';\ncreateHash(algo);\n",
    ),
    (
        "js.jwt_none_or_no_verify",
        "const jwt = require('jsonwebtoken');\nconst claims = jwt.decode(token);\n",
        "const jwt = require('jsonwebtoken');\nconst claims = jwt.verify(token, key);\n",
    ),
    (
        "js.jwt_none_or_no_verify",
        "// a\njwt.verify(token, key, { algorithms: ['HS256', 'none'] });\n",
        "// a\njwt.verify(token, key, { algorithms: ['HS256'] });\n",
    ),
    (
        "js.bind_all_interfaces",
        "// a\napp.listen(3000, '0.0.0.0');\n",
        "// a\napp.listen(3000, '127.0.0.1');\n",
    ),
    (
        "js.bind_all_interfaces",
        "// a\nserver.listen({ port: 80, host: '::' });\n",
        "// a\nserver.listen({ port: 80, host: 'localhost' });\n",
    ),
    (
        "js.cors_any_origin_credentials",
        "// a\napp.use(cors({ origin: '*', credentials: true }));\n",
        "// a\napp.use(cors({ origin: 'https://a.example', credentials: true }));\n",
    ),
    (
        "js.cors_any_origin_credentials",
        "// a\nconst io = new Server(s, { cors: { origin: true, credentials: true } });\n",
        "// a\n"
        "const io = new Server(s, { cors: { origin: ['https://a.example'], credentials: true } "
        "});\n",
    ),
    (
        "js.cors_any_origin",
        "// a\napp.use(cors({ origin: '*' }));\n",
        "// a\napp.use(cors({ origin: allowed }));\n",
    ),
    (
        "js.cors_any_origin",
        "// a\nres.setHeader('Access-Control-Allow-Origin', '*');\n",
        "// a\nres.setHeader('Access-Control-Allow-Origin', 'https://a.example');\n",
    ),
    (
        "js.cors_any_origin",
        "// a\nconst headers = { 'Access-Control-Allow-Origin': '*' };\n",
        "// a\nconst headers = { 'Access-Control-Allow-Methods': '*' };\n",
    ),
    (
        "js.tls_old_version",
        "// a\nconst o = { minVersion: 'TLSv1', key };\n",
        "// a\nconst o = { minVersion: 'TLSv1.2', key };\n",
    ),
    (
        "js.tls_old_version",
        "// a\nhttps.request({ secureProtocol: 'TLSv1_1_method' });\n",
        "// a\nhttps.request({ secureProtocol: 'TLS_method' });\n",
    ),
    (
        "js.weak_cipher",
        "// a\nconst c = crypto.createCipheriv('des-ede3-cbc', key, iv);\n",
        "// a\nconst c = crypto.createCipheriv('aes-256-gcm', key, iv);\n",
    ),
    (
        "js.weak_cipher",
        "// a\nconst d = createDecipheriv('AES-128-ECB', key, null);\n",
        "// a\nconst d = createDecipheriv('aes-128-cbc', key, iv);\n",
    ),
    (
        "js.cookie_insecure",
        "// a\napp.use(session({ secret: s, cookie: { secure: false } }));\n",
        "// a\napp.use(session({ secret: s, cookie: { secure: true, httpOnly: true } }));\n",
    ),
    (
        "js.cookie_insecure",
        "// a\nres.cookie('sid', sid, { httpOnly: false });\n",
        "// a\nres.cookie('sid', sid, { httpOnly: true, secure: true });\n",
    ),
]
JSX = [  # JSX is only parsed in .js/.jsx files: the TypeScript grammar has no JSX (.tsx unwired)
    (
        "js.dangerously_set_inner_html",
        "// a\nconst v = <div dangerouslySetInnerHTML={{ __html: html }} />;\n",
        "// a\nconst v = <div dangerouslySetInnerHTML={{ __html: '<b>x</b>' }} />;\n",
    ),
    (
        "js.dangerously_set_inner_html",
        "// a\nconst v = <div dangerouslySetInnerHTML={markup()} />;\n",
        "// a\nconst v = <div title={markup()} />;\n",
    ),
]
BOTH = [(lang, *case) for case in CASES for lang in LANGUAGES] + [("javascript", *c) for c in JSX]


@pytest.mark.parametrize(("language", "rule_id", "vulnerable", "twin"), BOTH)
def test_rule_fires_on_vulnerable_line_and_not_on_twin(
    language: str, rule_id: str, vulnerable: str, twin: str
) -> None:
    assert _scan(language, vulnerable) == [(rule_id, 2)]
    assert _scan(language, twin) == []


def test_every_js_rule_has_cases_and_a_pinned_table_entry() -> None:
    ids = {rule.rule_id for rule in JS_RULES}
    assert ids == {case[0] for case in CASES}
    expected = {
        "js.eval": ("CWE-95", Severity.HIGH),
        "js.child_process_exec": ("CWE-78", Severity.HIGH),
        "js.inner_html": ("CWE-79", Severity.HIGH),
        "js.dangerously_set_inner_html": ("CWE-79", Severity.HIGH),
        "js.sql_concat": ("CWE-89", Severity.HIGH),
        "js.tls_reject_unauthorized_off": ("CWE-295", Severity.HIGH),
        "js.math_random_secret": ("CWE-338", Severity.MEDIUM),
        "js.weak_hash": ("CWE-327", Severity.MEDIUM),
        "js.jwt_none_or_no_verify": ("CWE-347", Severity.MEDIUM),
        "js.bind_all_interfaces": ("CWE-1327", Severity.INFO),
        "js.cors_any_origin_credentials": ("CWE-942", Severity.HIGH),
        "js.cors_any_origin": ("CWE-942", Severity.LOW),
        "js.tls_old_version": ("CWE-326", Severity.MEDIUM),
        "js.weak_cipher": ("CWE-327", Severity.MEDIUM),
        "js.cookie_insecure": ("CWE-614", Severity.MEDIUM),
    }
    assert {i: (RULES[i].cwe, RULES[i].severity) for i in ids} == expected
    assert {rule.language for rule in JS_RULES} == set(LANGUAGES)
    assert all("safe" not in (RULES[i].plain + RULES[i].explanation).lower() for i in ids)


# Near misses that guard recall: require/import forms are resolved.
RESOLVED = [
    ("import * as cp from 'child_process';\ncp.execSync(cmd);\n", "js.child_process_exec"),
    ("import cp from 'node:child_process';\ncp.exec(cmd);\n", "js.child_process_exec"),
    ("// a\nrequire('child_process').exec(cmd);\n", "js.child_process_exec"),
    ("// a\nchild_process.exec(cmd);\n", "js.child_process_exec"),
    ("const cp = require('child_process');\ncp?.exec(cmd);\n", "js.child_process_exec"),
    ("import jwt from 'jsonwebtoken';\njwt.decode(token);\n", "js.jwt_none_or_no_verify"),
    ("import { decode } from 'jsonwebtoken';\ndecode(token);\n", "js.jwt_none_or_no_verify"),
    ("// a\njwt.sign(p, k, { algorithm: 'none' });\n", "js.jwt_none_or_no_verify"),
    ("// a\neval(/* note */ code);\n", "js.eval"),
    ("// a\neval(this.code);\n", "js.eval"),
    ("// a\nel.innerHTML = { a }.a;\n", "js.inner_html"),
    ("// a\nconst o = { 'rejectUnauthorized': false };\n", "js.tls_reject_unauthorized_off"),
    ("// a\nprocess.env['NODE_TLS_REJECT_UNAUTHORIZED'] = 0;\n", "js.tls_reject_unauthorized_off"),
    (
        "class A {\n  secretKey() { return [1].map(() => Math.random()); }\n}\n",
        "js.math_random_secret",
    ),
    (
        "const o = {\n  apiToken: function () { return Math.random(); } };\n",
        "js.math_random_secret",
    ),
    ("exports.newPassword = () => {\n  return Math.random(); };\n", "js.math_random_secret"),
]


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize(("source", "rule_id"), RESOLVED)
def test_imports_and_forms_are_resolved(language: str, source: str, rule_id: str) -> None:
    assert _scan(language, source) == [(rule_id, 2)]


# False-positive probes: same names, other modules or shapes.
NOT_FIRING = [
    "import { exec } from 'shelljs';\nexec(cmd);\n",  # not child_process
    "const db = require('mysql');\nconst m = /x/.exec(s);\n",
    "const cp = require('child_process');\ncp.spawn('ls', [dir]);\n",
    "import * as jwt from 'jose';\njwt.decode(token);\n",  # not jsonwebtoken
    "const jwt = require('jwt-simple');\njwt.decode(token, secret);\n",  # verifies by itself
    "const jwt = require('jsonwebtoken');\njwt.decode(t);\njwt.verify(t, k);\n",  # verify in file
    "const x = obj.eval(code);\n",  # a method named eval
    "const t = setTimeout(handler, 10);\n",
    "el.innerHTML = '<b>' + 'x' + '</b>';\n",  # all literal
    "const h = el.innerHTML;\n",  # read, not written
    "db.query(sql`SELECT * FROM t WHERE id = ${id}`);\n",  # tagged template (parameterised)
    "db.select('SELECT ' + x);\n",
    "const o = { rejectUnauthorized: isProd };\n",
    "function token() { return 1; }\nconst n = Math.random();\n",  # random outside the function
    "function rollDice() { return Math.random(); }\n",
    "const h = crypto.createHash('sha512');\n",
    "const v = obj.dangerouslySetInnerHTML;\n",
    "jwt.verify(t, k, { algorithms: ['RS256'] });\n",
    "app.listen(port);\n",  # Node's default: not written out, not reported
    "const host = '0.0.0.0';\n",  # not a listen argument
    "app.connect(80, '0.0.0.0');\n",
    "app.use(cors());\n",  # the cors package's default: not reported (not written out)
    "app.use(cors({ origin: '*.example.com' }));\n",
    "res.setHeader('Content-Type', '*');\n",
    "const o = { origin: '*', credentials: true };\n",  # not given to cors
    "const o = { minVersion: 'TLSv1.3' };\n",
    "const o = { version: 'TLSv1' };\n",
    "crypto.createHash('des');\n",
    "crypto.createCipheriv(alg, key, iv);\n",  # a name: not checked
    "const o = { secure: false };\n",  # not a cookie option
    "res.cookie('a', v, { secure: true });\n",
    "res.json({ cookie: { sameSite: false } });\n",
]


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize("source", NOT_FIRING)
def test_false_positive_probes_do_not_fire(language: str, source: str) -> None:
    assert _scan(language, source) == []


# Documented limits: these are NOT detected (the rule explanations and the did-not-check list
# say so). If one starts firing, update the wording.
NOT_DETECTED = [
    "import { exec as run } from 'child_process';\nrun(cmd);\n",  # a renamed imported function
    "const { exec: run } = require('child_process');\nrun(cmd);\n",
    "const run = require('child_process').exec;\nrun(cmd);\n",  # alias of a member, indirect
    "const { promisify } = require('util');\npromisify(cp.exec)(cmd);\n",
    "const q = 'SELECT * FROM t WHERE id = ' + id;\ndb.query(q);\n",  # built on another line
    "const k = 'innerHTML';\nel[k] = html;\n",
    "const cp = require('child_process');\ncp.spawn(cmd, { shell: true });\n",
    "el.insertAdjacentHTML('beforeend', html);\n",
    "function gen() { return Math.random(); }\nconst token = gen();\n",  # name on the caller
    "import * as cp from './child_process';\ncp.exec(cmd);\n",  # a local file of that name
    "// a\ndb.query(('SELECT ' + id));\n",  # parenthesised argument
    "// a\n(0, eval)(code);\n",
    "// a\nglobalThis.Function(code);\n",
    "// a\nconst p = { 'dangerouslySetInnerHTML': { __html: h } };\n",  # quoted key
    "// a\nx({ algorithms: ['None'] });\n",  # jsonwebtoken names are case-sensitive
]


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize("source", NOT_DETECTED)
def test_documented_limits_are_not_detected(language: str, source: str) -> None:
    assert _scan(language, source) == []


def test_typescript_type_syntax_does_not_hide_a_call() -> None:
    source = "function f(x: unknown): void {\n  eval(x as string);\n}\n"
    assert _scan("typescript", source) == [("js.eval", 2)]
    source = "const cp: typeof import('child_process') = require('child_process');\ncp.exec(c!);\n"
    assert _scan("typescript", source) == [("js.child_process_exec", 2)]


def test_one_hit_per_rule_per_line_and_lines_in_order() -> None:
    source = "// a\neval(a); eval(b);\nel.innerHTML = x;\neval(c);\n"
    assert _scan("javascript", source) == [("js.eval", 2), ("js.inner_html", 3), ("js.eval", 4)]


def test_many_matches_capped_at_20_per_rule_per_file_and_counted() -> None:
    budget = Budget(60)
    hits = _scan("javascript", "// a\n" + "eval(x);\n" * 10_000, budget)
    assert hits == [("js.eval", n) for n in range(2, 22)]
    assert budget.skipped == {"rule_cap": 9_980}


def test_no_full_secret_in_a_snippet() -> None:
    source = 'el.innerHTML = x + "AKIAABCDEFGHIJKLMNOP";\n'
    for language in LANGUAGES:
        data = source.encode()
        (hit,) = scan(language, _tree(language, data), data, Budget(60))
        assert "AKIA" not in hit.snippet and hit.snippet.startswith("(line not shown")


def test_deeply_nested_huge_line_and_syntax_error_files_do_not_crash() -> None:
    nested = "x = " + "[" * 10_000 + "]" * 10_000 + ";\neval(y);\n"
    assert _scan("javascript", nested) == [("js.eval", 2)]
    data = ("var a = 1; " * 90_000 + "eval(y);\n").encode()  # about 1 MB on one line
    hits = scan("javascript", _tree("javascript", data), data, Budget(60))
    assert [(h.rule_id, h.line, h.snippet) for h in hits] == [("js.eval", 1, "eval(y);")]
    assert _scan("typescript", "function f( {\n  eval(y);\nel.innerHTML = z\n") != []


def _zip(files: dict[str, bytes]) -> AnalysisInput:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return AnalysisInput(InputType.REPOSITORY, "repo.zip", buf.getvalue(), ())


def test_engine_runs_js_rules_on_js_and_ts_files_and_skips_big_minified_lines() -> None:
    minified = b"var a=[1,2,3].map(function(x){return x*2});" * 120_000  # 5.3 MB, one line
    assert len(minified) > 5_000_000 and b"\n" not in minified
    repo = {
        "web/app.js": b"// a\nel.innerHTML = name;\n",
        "web/app.mjs": b"// a\neval(code);\n",
        "web/view.jsx": b"// a\nconst v = <p dangerouslySetInnerHTML={{ __html: h }} />;\n",
        "src/server.ts": b"// a\npool.query(`SELECT ${id}`);\n",
        "web/bundle.js": minified,  # past the per-file size limit
        "web/vendor.min.js": minified,  # minified by name
    }
    t0 = time.perf_counter()
    findings = CodebaseEngine().analyze(_zip(repo)).findings
    assert time.perf_counter() - t0 < 10
    got = sorted((f.rule_id, f.file_path, f.line_start) for f in findings if f.line_start)
    assert got == [
        ("js.dangerously_set_inner_html", "web/view.jsx", 2),
        ("js.eval", "web/app.mjs", 2),
        ("js.inner_html", "web/app.js", 2),
        ("js.sql_concat", "src/server.ts", 2),
    ]
    truncated = next(f for f in findings if f.rule_id == "code.truncated")
    assert truncated.evidence == "Skipped: file_too_large 1, minified 1"
    assert all(f.confidence is None for f in findings)


def test_math_random_deep_in_a_tree_is_checked_quickly() -> None:
    # Node.parent walks down from the root each time: going up 2,000 levels for every match
    # took over 60 s here; the check now goes down from the root once per match.
    deep = "[" * 2000 + "Math.random()," * 6000 + "]" * 2000
    budget = Budget(60)
    t0 = time.perf_counter()
    hits = _scan("javascript", f"function makeToken() {{\n  return {deep};\n}}\n", budget)
    assert hits == [("js.math_random_secret", 2)] and time.perf_counter() - t0 < 5
    assert _scan("javascript", f"function f() {{\n  return {deep};\n}}\n") == []


def test_function_with_many_arguments_is_one_match() -> None:
    budget = Budget(60)
    hits = _scan("javascript", "// a\nnew Function(" + "a," * 50_000 + "body);\n", budget)
    assert hits == [("js.eval", 2)] and budget.skipped == {}


def test_typescript_import_equals_require_is_not_resolved() -> None:
    source = "import cp = require('child_process');\ncp.exec(cmd);\n"
    assert _scan("typescript", source) == []  # documented limit


def _names(n: int) -> dict[str, str]:
    shorthand = "a," * n
    pairs = "a: b," * n
    return {
        "destructured": f"const {{ exec, {shorthand} z }} = require('child_process');\n",
        "pairs": f"const {{ exec: exec, {pairs} z: y }} = require('child_process');\n",
        "imports": f"import {{ exec, {shorthand} z }} from 'child_process';\n",
    }


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize("form", ["destructured", "pairs", "imports"])
def test_import_lines_with_many_names_are_linear_and_capped(language: str, form: str) -> None:
    # One state per name used to stay open until `require(...)`/`from` was reached: 20,000
    # names took about 17 s. The whole list is now one match, walked in Python up to a cap.
    budget = Budget(60)
    t0 = time.perf_counter()
    hits = _scan(language, _names(20_000)[form] + "exec(cmd);\n", budget)
    assert time.perf_counter() - t0 < 1
    assert hits == [("js.child_process_exec", 2)]  # names before the cap are still resolved
    assert budget.skipped == {"import_cap": 20_002 - MAX_NAMES}


def test_secret_function_nested_past_the_walk_is_counted() -> None:
    deep = "[" * 2100 + "function makeToken() { return Math.random(); }" + "]" * 2100
    budget = Budget(60)
    assert _scan("javascript", f"// a\nx = {deep};\n", budget) == []
    assert budget.skipped == {"rule_cap": 1}


def test_cors_with_credentials_is_one_high_finding_not_two() -> None:
    for language in LANGUAGES:
        source = "// a\napp.use(cors({ credentials: true, origin: '*' }));\n"
        assert _scan(language, source) == [("js.cors_any_origin_credentials", 2)]


def test_cors_object_with_many_pairs_is_read_once_and_capped() -> None:
    budget = Budget(60)
    source = "// a\ncors({ " + "a: 1, " * 5_000 + "origin: '*' });\n"
    t0 = time.perf_counter()
    assert _scan("javascript", source, budget) == []  # the origin is past the items read
    assert time.perf_counter() - t0 < 5 and budget.skipped == {"rule_cap": 1}


def test_clean_express_app_bound_to_localhost_has_no_low() -> None:
    app = (
        "const express = require('express');\n"
        "const cors = require('cors');\n"
        "const session = require('express-session');\n"
        "const app = express();\n"
        "app.use(cors({ origin: ['https://app.example'], credentials: true }));\n"
        "app.use(session({ secret: process.env.S, cookie: { secure: true, httpOnly: true } }));\n"
        "app.get('/', (req, res) => res.cookie('a', 'b', { secure: true }).send('ok'));\n"
        "app.listen(3000, '127.0.0.1');\n"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app/server.js", app)
    item = AnalysisInput(InputType.REPOSITORY, "r.zip", buf.getvalue(), ())
    findings = CodebaseEngine().analyze(item).findings
    assert [f.rule_id for f in findings if f.severity is not Severity.INFO] == []


@pytest.mark.parametrize("language", ("javascript", "typescript"))
def test_lowercase_cors_header_fires_in_a_file_without_the_word_cors(language: str) -> None:
    source = "function h(res) {\n  res.setHeader('access-control-allow-origin', '*');\n}\n"
    assert _scan(language, source) == [("js.cors_any_origin", 2)]
