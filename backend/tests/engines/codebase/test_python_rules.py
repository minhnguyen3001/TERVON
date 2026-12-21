"""Python pattern rules: each vulnerable snippet fires on its line, its safe-shaped twin does not,
and the near misses below pin what is (and is not) detected. All code here is synthetic and is
only parsed, never run."""

import pytest
import tree_sitter

from tervon.engines.base import Severity
from tervon.engines.codebase.budget import Budget
from tervon.engines.codebase.lang_python import RULES as PY_RULES
from tervon.engines.codebase.lang_python import scan
from tervon.engines.codebase.parsers import parse_bounded
from tervon.engines.codebase.rules import RULES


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
        "import flask\napp.run(host='0.0.0.0', debug=True)\n",
        "import flask\napp.run(debug=False)\n",
    ),
    (
        "py.tempfile_mktemp",
        "import tempfile\nname = tempfile.mktemp()\n",
        "import tempfile\nfd, name = tempfile.mkstemp()\n",
    ),
]


@pytest.mark.parametrize(("rule_id", "vulnerable", "twin"), CASES)
def test_rule_fires_on_vulnerable_line_and_not_on_twin(
    rule_id: str, vulnerable: str, twin: str
) -> None:
    assert _hits(vulnerable) == [(rule_id, 2)]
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
