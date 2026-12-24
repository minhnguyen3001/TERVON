"""Python pattern rules: each vulnerable snippet fires on its line, its safe-shaped twin does not,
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
from tervon.engines.codebase.lang_python import RULES as PY_RULES
from tervon.engines.codebase.lang_python import scan
from tervon.engines.codebase.parsers import parse_bounded
from tervon.engines.codebase.rules import RULES
from tervon.intake.types import InputType


def _tree(data: bytes) -> tree_sitter.Tree:
    tree = parse_bounded("python", data, 3.0, lambda: False)  # as the engine parses
    assert tree is not None
    return tree


def _hits(source: str, budget: Budget | None = None) -> list[tuple[str, int]]:
    data = source.encode()
    return [(h.rule_id, h.line) for h in scan(_tree(data), data, budget or Budget(60))]


# (rule id, vulnerable code on line 2, its safe-shaped twin on line 2); line 1 is the import.
CASES = [
    ("py.eval_exec", "import x\neval(user_input)\n", "import x\neval('1 + 1')\n"),
    ("py.eval_exec", "import x\nexec(f'run {code}')\n", "import x\nexec('pass')\n"),
    ("py.os_system", "import os\nos.system('ls ' + path)\n", "import os\nos.system('ls -l')\n"),
    ("py.os_system", "import os\nos.popen(cmd)\n", "import os\nos.popen('date')\n"),
    (
        "py.subprocess_shell",
        "import subprocess\nsubprocess.run(cmd, shell=True)\n",
        "import subprocess\nsubprocess.run('ls -l', shell=True)\n",
    ),
    (
        "py.subprocess_shell",
        "import subprocess\nsubprocess.Popen(f'echo {name}', shell=True)\n",
        "import subprocess\nsubprocess.Popen(cmd, shell=False)\n",
    ),
    ("py.pickle_load", "import pickle\npickle.load(f)\n", "import json\njson.load(f)\n"),
    (
        "py.pickle_load",
        "import pickle\npickle.loads(data)\n",
        "import pickle\npickle.dumps(data)\n",
    ),
    (
        "py.pickle_load",
        "import marshal\nmarshal.loads(blob)\n",
        "import marshal\nmarshal.dumps(x)\n",
    ),
    (
        "py.yaml_unsafe_load",
        "import yaml\nyaml.load(text, Loader=yaml.Loader)\n",
        "import yaml\nyaml.load(text, Loader=yaml.SafeLoader)\n",
    ),
    (
        "py.yaml_unsafe_load",
        "import yaml\nyaml.load(text)\n",
        "import yaml\nyaml.safe_load(text)\n",
    ),
    (
        "py.yaml_unsafe_load",
        "import yaml\nyaml.unsafe_load(text)\n",
        "import yaml\nyaml.load(text, yaml.CSafeLoader)\n",
    ),
    (
        "py.sql_concat",
        "import db\ncur.execute('SELECT * FROM t WHERE id = ' + uid)\n",
        "import db\ncur.execute('SELECT * FROM t WHERE id = %s', (uid,))\n",
    ),
    (
        "py.sql_concat",
        "import db\ncur.execute(f'SELECT * FROM t WHERE id = {uid}')\n",
        "import db\ncur.execute('SELECT * FROM t WHERE id = ?', [uid])\n",
    ),
    (
        "py.sql_concat",
        "import db\ncur.execute('DELETE FROM t WHERE id = %s' % uid)\n",
        "import db\ncur.execute('SELECT ' + 'name FROM t')\n",
    ),
    (
        "py.sql_concat",
        "import db\nconn.executemany('INSERT INTO {} VALUES (?)'.format(table), rows)\n",
        "import db\nconn.executemany('INSERT INTO t VALUES (?)', rows)\n",
    ),
    (
        "py.weak_hash",
        "import hashlib\nhashlib.md5(data)\n",
        "import hashlib\nhashlib.sha256(data)\n",
    ),
    (
        "py.weak_hash",
        "import hashlib\nhashlib.sha1(data).hexdigest()\n",
        "import hashlib\nhashlib.md5(data, usedforsecurity=False)\n",
    ),
    (
        "py.tls_verify_off",
        "import requests\nrequests.get(url, verify=False)\n",
        "import requests\nrequests.get(url, verify=True)\n",
    ),
    (
        "py.flask_debug",
        "import flask\napp.run(host='127.0.0.1', debug=True)\n",
        "import flask\napp.run(debug=False)\n",
    ),
    (
        "py.tempfile_mktemp",
        "import tempfile\nname = tempfile.mktemp()\n",
        "import tempfile\nfd, name = tempfile.mkstemp()\n",
    ),
    (
        "py.bind_all_interfaces",
        "import flask\napp.run(host='0.0.0.0', port=8000)\n",
        "import flask\napp.run(host='127.0.0.1', port=8000)\n",
    ),
    (
        "py.bind_all_interfaces",
        "import socket\ns.bind(('::', 8080))\n",
        "import socket\ns.bind(('127.0.0.1', 8080))\n",
    ),
    (
        "py.bind_all_interfaces",
        'import uvicorn\nuvicorn.run(app, host="0.0.0.0")\n',
        "import uvicorn\nuvicorn.run(app, host=HOST)\n",
    ),
    (
        "py.cors_any_origin_credentials",
        "from flask_cors import CORS\nCORS(app, origins='*', supports_credentials=True)\n",
        "from flask_cors import CORS\n"
        "CORS(app, origins='https://a.example', supports_credentials=True)\n",
    ),
    (
        "py.cors_any_origin_credentials",
        "import x\n"
        "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)\n",
        "import x\n"
        "app.add_middleware(CORSMiddleware, allow_origins=ORIGINS, allow_credentials=True)\n",
    ),
    (
        "py.cors_any_origin",
        "from flask_cors import CORS\nCORS(app, origins='*')\n",
        "from flask_cors import CORS\nCORS(app, origins=['https://a.example'])\n",
    ),
    (
        "py.cors_any_origin",
        "import x\n"
        "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=False)\n",
        "import x\napp.add_middleware(CORSMiddleware, allow_origins=['https://a.example'])\n",
    ),
    (
        "py.cors_any_origin",
        "import x\nresp.headers['Access-Control-Allow-Origin'] = '*'\n",
        "import x\nresp.headers['Access-Control-Allow-Origin'] = 'https://a.example'\n",
    ),
    (
        "py.cors_any_origin",
        "import x\nCORS_ALLOW_ALL_ORIGINS = True\n",
        "import x\nCORS_ALLOW_ALL_ORIGINS = False\n",
    ),
    (
        "py.tls_old_version",
        "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n",
        "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n",
    ),
    (
        "py.tls_old_version",
        "import ssl\nctx.minimum_version = ssl.TLSVersion.TLSv1_1\n",
        "import ssl\nctx.minimum_version = ssl.TLSVersion.TLSv1_2\n",
    ),
    (
        "py.weak_cipher",
        "from Crypto.Cipher import DES\nc = DES.new(key, DES.MODE_CBC, iv)\n",
        "from Crypto.Cipher import AES\nc = AES.new(key, AES.MODE_GCM)\n",
    ),
    (
        "py.weak_cipher",
        "from Crypto.Cipher import AES\nc = AES.new(key, AES.MODE_ECB)\n",
        "from Crypto.Cipher import AES\nc = AES.new(key, AES.MODE_CBC, iv)\n",
    ),
    (
        "py.weak_cipher",
        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
        "c = Cipher(algorithms.AES(key), modes.ECB())\n",
        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
        "c = Cipher(algorithms.AES(key), modes.GCM(iv))\n",
    ),
    (
        "py.weak_cipher",
        "from cryptography.hazmat.primitives.ciphers import algorithms\n"
        "a = algorithms.TripleDES(key)\n",
        "from mylib import algorithms\na = algorithms.TripleDES(key)\n",
    ),
    (
        "py.cookie_insecure",
        "import flask\nresp.set_cookie('sid', sid, secure=False)\n",
        "import flask\nresp.set_cookie('sid', sid, secure=True, httponly=True)\n",
    ),
    (
        "py.cookie_insecure",
        "import x\nSESSION_COOKIE_SECURE = False\n",
        "import x\nSESSION_COOKIE_SECURE = True\n",
    ),
    (
        "py.cookie_insecure",
        "import x\napp.config['SESSION_COOKIE_HTTPONLY'] = False\n",
        "import x\napp.config['SESSION_COOKIE_HTTPONLY'] = True\n",
    ),
    (
        "py.jwt_no_verify",
        "import jwt\nclaims = jwt.decode(t, options={'verify_signature': False})\n",
        "import jwt\nclaims = jwt.decode(t, key, algorithms=['HS256'])\n",
    ),
    (
        "py.jwt_no_verify",
        "import jwt\nclaims = jwt.decode(t, key, algorithms=['none'])\n",
        "import jwt\n"
        "claims = jwt.decode(t, key, options={'verify_exp': False}, algorithms=['RS256'])"
        "\n",
    ),
    (
        "py.insecure_random",
        "import random\ndef make_token():\n    return random.choice(ALPHABET)\n",
        "import secrets\ndef make_token():\n    return secrets.choice(ALPHABET)\n",
    ),
]


@pytest.mark.parametrize(("rule_id", "vulnerable", "twin"), CASES)
def test_rule_fires_on_vulnerable_line_and_not_on_twin(
    rule_id: str, vulnerable: str, twin: str
) -> None:
    line = 3 if rule_id == "py.insecure_random" else 2  # line 2 is its def
    assert _hits(vulnerable) == [(rule_id, line)]
    assert _hits(twin) == []


def test_every_python_rule_has_a_case_and_a_pinned_table_entry() -> None:
    ids = {rule.rule_id for rule in PY_RULES}
    assert ids == {case[0] for case in CASES}
    expected = {
        "py.eval_exec": ("CWE-95", Severity.HIGH),
        "py.os_system": ("CWE-78", Severity.HIGH),
        "py.subprocess_shell": ("CWE-78", Severity.HIGH),
        "py.pickle_load": ("CWE-502", Severity.HIGH),
        "py.yaml_unsafe_load": ("CWE-502", Severity.HIGH),
        "py.sql_concat": ("CWE-89", Severity.HIGH),
        "py.weak_hash": ("CWE-327", Severity.MEDIUM),
        "py.tls_verify_off": ("CWE-295", Severity.HIGH),
        "py.flask_debug": ("CWE-489", Severity.MEDIUM),
        "py.tempfile_mktemp": ("CWE-377", Severity.LOW),
        "py.bind_all_interfaces": ("CWE-1327", Severity.INFO),
        "py.cors_any_origin_credentials": ("CWE-942", Severity.HIGH),
        "py.cors_any_origin": ("CWE-942", Severity.LOW),
        "py.tls_old_version": ("CWE-326", Severity.MEDIUM),
        "py.weak_cipher": ("CWE-327", Severity.MEDIUM),
        "py.cookie_insecure": ("CWE-614", Severity.MEDIUM),
        "py.jwt_no_verify": ("CWE-347", Severity.HIGH),
        "py.insecure_random": ("CWE-338", Severity.MEDIUM),
    }
    assert {i: (RULES[i].cwe, RULES[i].severity) for i in ids} == expected
    assert all(rule.language == "python" for rule in PY_RULES)


# Near misses that guard recall: import aliases and from-imports are resolved.
RESOLVED = [
    ("from os import system\nsystem(cmd)\n", "py.os_system"),
    ("import os as o\no.system(cmd)\n", "py.os_system"),
    ("import pickle as p\np.loads(data)\n", "py.pickle_load"),
    ("from pickle import loads\nloads(data)\n", "py.pickle_load"),
    ("from yaml import load, Loader\nload(text, Loader=Loader)\n", "py.yaml_unsafe_load"),
    ("from hashlib import md5\nmd5(data)\n", "py.weak_hash"),
    ("import tempfile as t\nt.mktemp()\n", "py.tempfile_mktemp"),
    ("from subprocess import run as r\nr(cmd, shell=True)\n", "py.subprocess_shell"),
    ("import os\nos.system(  # comment\n    cmd)\n", "py.os_system"),
    ("import subprocess\nsubprocess.run(args=cmd, shell=True)\n", "py.subprocess_shell"),
]


@pytest.mark.parametrize(("source", "rule_id"), RESOLVED)
def test_aliases_and_from_imports_are_resolved(source: str, rule_id: str) -> None:
    assert _hits(source) == [(rule_id, 2)]


def test_resolved_safe_loader_and_other_modules_do_not_fire() -> None:
    assert _hits("from yaml import load, SafeLoader\nload(text, Loader=SafeLoader)\n") == []
    assert _hits("import yaml as y\ny.load(text, Loader=y.SafeLoader)\n") == []
    assert _hits("from mylib import system\nsystem(cmd)\n") == []  # not os.system
    assert _hits("from mylib import eval\neval(cmd)\n") == []  # not the builtin
    assert _hits("import mylib\nmylib.loads(data)\n") == []
    assert _hits("x = obj.system(cmd)\n") == []
    assert _hits("import subprocess\nsubprocess.run(check=True, shell=True)\n") == []


# Documented limits: these are NOT detected (rules.py explanation and the did-not-check list say
# so). If one starts firing, update the wording.
NOT_DETECTED = [
    "from os import system as run_it\nrun_it(cmd)\n",  # a renamed imported function
    "import os\nf = os.system\nf(cmd)\n",  # an indirect call
    "import os\ngetattr(os, 'system')(cmd)\n",
    "q = 'SELECT * FROM t WHERE id = ' + uid\ncur.execute(q)\n",  # query built on another line
    "import subprocess\nsubprocess.run(shell=True, args=cmd)\n",  # shell=True given first
    "import hashlib\nhashlib.new('md5')\n",
    "import requests\ns = requests.Session()\ns.verify = False\n",
    "from os import *\nsystem(cmd)\n",  # star import
    "from .compat import loads\nloads(data)\n",  # relative import (may re-export pickle)
]


@pytest.mark.parametrize("source", NOT_DETECTED)
def test_documented_limits_are_not_detected(source: str) -> None:
    assert _hits(source) == []


def test_one_hit_per_rule_per_line_and_lines_in_order() -> None:
    source = "import os\nos.system(a); os.system(b)\neval(x)\nos.popen(c)\n"
    assert _hits(source) == [("py.os_system", 2), ("py.eval_exec", 3), ("py.os_system", 4)]


def test_many_matches_capped_at_20_per_rule_per_file_and_counted() -> None:
    budget = Budget(60)
    hits = _hits("import os\n" + "os.system(x)\n" * 10_000, budget)
    assert hits == [("py.os_system", n) for n in range(2, 22)]
    # The 20 kept matches stop the rule; the 9,980 matches after them are never examined.
    assert budget.skipped == {"rule_cap": 9_980}


def test_deeply_nested_and_huge_line_and_syntax_error_files_do_not_crash() -> None:
    nested = "x = " + "[" * 10_000 + "]" * 10_000 + "\neval(y)\n"
    assert _hits(nested) == [("py.eval_exec", 2)]
    huge = "x = 1; " * 100_000 + "eval(y)\n"
    budget = Budget(60)
    data = huge.encode()
    hits = scan(_tree(data), data, budget)
    assert [(h.rule_id, h.line) for h in hits] == [("py.eval_exec", 1)]
    assert hits[0].snippet == "eval(y)"  # a long line is shown from the hit, not its start
    assert _hits("def f(:\n    eval(y)\nos.system(z\n") != []  # syntax errors: still scanned


def test_keyword_rules_need_the_named_keyword_and_method() -> None:
    # The keyword and method names are checked by #eq? query predicates: pin that they filter.
    assert _hits("import subprocess\nsubprocess.run(cmd, check=True)\n") == []
    assert _hits("import requests\nrequests.get(url, stream=False)\n") == []
    assert _hits("app.run(threaded=True)\napp.start(debug=True)\n") == []
    assert _hits("cur.fetch('SELECT ' + x)\n") == []


def test_literal_receivers_and_attribute_names_are_literal() -> None:
    assert _hits("cur.execute('select {}'.format('a'))\n") == []
    assert _hits("eval('1 + 1'.strip())\n") == []
    assert _hits("cur.execute('select {}'.format(name))\n") == [("py.sql_concat", 1)]
    assert _hits("eval(code.strip())\n") == [("py.eval_exec", 1)]
    assert _hits("eval('x'.a.b)\n") == [] and _hits("eval(a.b.c)\n") == [("py.eval_exec", 1)]


# Network, crypto and session rules: near misses that are detected, and probes that are not.
NETWORK_DETECTED = [
    ("import x\nserver = make_server(host='::', port=80)\n", "py.bind_all_interfaces", 2),
    (
        "from flask_cors import cross_origin\n@cross_origin(origins=['*'])\ndef f(): pass\n",
        "py.cors_any_origin",
        2,
    ),
    (
        "import x\nCORS(app,\n  supports_credentials=True, origins='*')\n",
        "py.cors_any_origin_credentials",
        2,
    ),  # credentials before the origin; the call's first line
    ("import x\nCORS_ORIGIN_ALLOW_ALL = True\n", "py.cors_any_origin", 2),
    ("from OpenSSL import SSL\nctx = SSL.Context(SSL.TLSv1_METHOD)\n", "py.tls_old_version", 2),
    ("import Cryptodome.Cipher.ARC4 as R\nc = R.new(key)\n", "py.weak_cipher", 2),
    (
        "from Crypto.Cipher import Blowfish\nc = Blowfish.new(key, Blowfish.MODE_CBC, iv)\n",
        "py.weak_cipher",
        2,
    ),
    ("import x\napp.config.update(SESSION_COOKIE_SECURE=False)\n", "py.cookie_insecure", 2),
    (
        "import x\nresponse.set_cookie('a', v, httponly=False, secure=True)\n",
        "py.cookie_insecure",
        2,
    ),
    (
        "from jose import jwt\njwt.decode(t, k, options={'verify_signature': False})\n",
        "py.jwt_no_verify",
        2,
    ),
    (
        "from random import randint\ndef reset_password():\n    x = 1\n    return randint(0, 9)\n",
        "py.insecure_random",
        4,
    ),
    (
        "import random\nclass A:\n    def secret_key(self):\n"
        "        return random.getrandbits(64)\n",
        "py.insecure_random",
        4,
    ),
]


@pytest.mark.parametrize(("source", "rule_id", "line"), NETWORK_DETECTED)
def test_network_near_misses_are_detected(source: str, rule_id: str, line: int) -> None:
    assert _hits(source) == [(rule_id, line)]


NETWORK_NOT_FIRING = [
    "import x\napp.run(host='0.0.0.0.1')\n",
    "import x\nprint('0.0.0.0')\n",  # not a host argument
    "import x\ns.connect(('0.0.0.0', 80))\n",  # connect, not bind
    "import x\nCORS(app)\n",  # flask-cors default: not reported (not written out)
    "import x\nCORS(app, origins='*.example.com')\n",
    "import x\nresp.headers['X-Frame-Options'] = '*'\n",
    "import x\nCORS_ALLOW_CREDENTIALS = True\n",
    "import x\nmy.PROTOCOL_TLS_CLIENT\n",
    "import x\nctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
    "from mylib import DES\nDES.new(key)\n",  # not pycryptodome
    "from Crypto.Cipher import AES\nAES.new(key, AES.MODE_CTR)\n",
    "import x\nresp.set_cookie('a', v, secure=True)\n",
    "import x\nresp.set_header('a', secure=False)\n",
    "import x\nSESSION_COOKIE_SAMESITE = False\n",
    "import jwt\njwt.decode(t, k, options={'verify_signature': True})\n",
    "import jwt\njwt.encode(p, k, algorithm='none')\n",  # encode only: not reported
    "import mylib\nmylib.decode(t, options={'verify_signature': False})\n",
    "import random\ndef shuffle_cards():\n    return random.choice(DECK)\n",
    "import random\nTOKEN = 1\nrandom.random()\n",  # not in a function named like a token
    "import secrets\ndef token():\n    return secrets.choice(A)\n",
]


@pytest.mark.parametrize("source", NETWORK_NOT_FIRING)
def test_network_probes_do_not_fire(source: str) -> None:
    assert _hits(source) == []


def test_cors_with_credentials_is_one_high_finding_not_two() -> None:
    source = "import x\nCORS(app, origins='*', supports_credentials=True)\n"
    assert _hits(source) == [("py.cors_any_origin_credentials", 2)]


def test_cors_call_with_many_arguments_is_read_once_and_capped() -> None:
    budget = Budget(60)
    source = "import x\nCORS(app, " + "a=1, " * 5_000 + "origins='*')\n"
    t0 = time.perf_counter()
    assert _hits(source, budget) == []  # the origin is past the items read
    assert time.perf_counter() - t0 < 5
    assert budget.skipped == {"rule_cap": 1}


def test_random_deep_in_a_tree_is_checked_quickly() -> None:
    budget = Budget(60)
    deep = "x = " + "[" * 3000 + "random.random()" + "]" * 3000 + "\n"
    t0 = time.perf_counter()
    assert _hits("import random\ndef f():\n    " + deep, budget) == []
    assert time.perf_counter() - t0 < 5 and budget.skipped == {"rule_cap": 1}  # past the walk
    # The secret-named def is found on the way down, before the walk's limit.
    assert _hits("import random\ndef token():\n    " + deep) == [("py.insecure_random", 3)]


def test_clean_flask_app_bound_to_localhost_has_no_low() -> None:
    app = (
        "import os\n"
        "from flask import Flask\n"
        "from flask_cors import CORS\n"
        "app = Flask(__name__)\n"
        "app.config['SESSION_COOKIE_SECURE'] = True\n"
        "app.config['SESSION_COOKIE_HTTPONLY'] = True\n"
        "CORS(app, origins=['https://app.example'], supports_credentials=True)\n"
        "@app.route('/')\n"
        "def index():\n"
        "    resp = app.make_response('ok')\n"
        "    resp.set_cookie('a', 'b', secure=True, httponly=True)\n"
        "    return resp\n"
        "if __name__ == '__main__':\n"
        "    app.run(host='127.0.0.1', port=int(os.environ.get('PORT', '5000')))\n"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app/app.py", app)
    item = AnalysisInput(InputType.REPOSITORY, "r.zip", buf.getvalue(), ())
    findings = CodebaseEngine().analyze(item).findings
    assert [f.rule_id for f in findings if f.severity is not Severity.INFO] == []


@pytest.mark.parametrize(
    ("name", "fires"),
    [
        ("token", True),
        ("make_token", True),
        ("csrf_token", True),
        ("makeToken", True),
        ("new_password", True),
        ("api_key", True),
        ("tokenize", False),  # "token" is not a whole part of the name
        ("salted_list", False),
        ("secretary", False),
    ],
)
def test_insecure_random_needs_a_whole_secret_word_in_the_function_name(
    name: str, fires: bool
) -> None:
    source = f"import random\ndef {name}(t):\n    return random.choice(t)\n"
    assert _hits(source) == ([("py.insecure_random", 3)] if fires else [])
