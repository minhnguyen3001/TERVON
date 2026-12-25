"""Secrets rules. Every credential here is SYNTHETIC: invented for these tests, never a real
key, and assembled from split strings so the repository itself does not trip secret scanners."""

import base64
import io
import json
import re
import sys
import time
import zipfile

import pytest

from tervon.engines.base import AnalysisInput, FindingData, Severity
from tervon.engines.codebase import CodebaseEngine
from tervon.engines.codebase.budget import Budget, SkipReason
from tervon.engines.codebase.files import display_path
from tervon.engines.codebase.rules import RULES
from tervon.engines.codebase.secrets import (
    MAX_EXAMINED,
    MAX_HITS,
    MAX_LINE,
    RawHit,
    mask,
    scan_secrets,
)
from tervon.intake.types import InputType
from tervon.workers.isolation import run_isolated


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


# SYNTHETIC values, split so no full token appears in this file.
AWS = "AK" + "IA" + "SYNTHETICTEST000"
GITHUB = "gh" + "p_" + "Synthetic0Test0Token0Not0Real0000000"
GITHUB_PAT = "github" + "_pat_" + "11SYNTHETIC0000000000_" + "x" * 59
SLACK = "xo" + "xb-" + "000000000000-000000000000-SyntheticTestOnly"
STRIPE = "sk" + "_live_" + "SyntheticTestOnly0000000000"
GOOGLE = "AI" + "za" + "SyntheticTestOnly-000000000000000_x"  # AIza + 35
JWT = ".".join(
    (_b64(b'{"alg":"HS256"}'), _b64(b'{"sub":"synthetic-test"}'), _b64(b"synthetic-signature"))
)
PEM = "-----BEGIN " + "RSA PRIVATE" + " KEY-----"
GENERIC = "Synth3tic-T3st-Va1ue-9xQ"  # 24 chars, entropy well above 3 bits per char

TRUE_POSITIVES = {
    "secret.private_key": f"{PEM}\nMIIsynthetic\n",
    "secret.aws_access_key": f'key = "{AWS}"\n',
    "secret.github_token": f"TOKEN={GITHUB}\nother={GITHUB_PAT}\n",
    "secret.slack_token": f"hook: {SLACK}\n",
    "secret.stripe_key": f"stripe.api_key = '{STRIPE}'\n",
    "secret.google_api_key": f'const k = "{GOOGLE}";\n',
    "secret.jwt": f"Authorization: Bearer {JWT}\n",
    "secret.generic_assignment": f'db_password = "{GENERIC}"\n',
}
NEAR_MISSES = {
    "secret.private_key": "-----BEGIN " + "PUBLIC KEY-----\n",
    "secret.aws_access_key": f'key = "{AWS[:-1]}"\nkey2 = "{AWS.lower()}"\n',
    "secret.github_token": f"TOKEN={GITHUB[:-1]}\n",
    "secret.slack_token": "hook: xo" + "xq-000000000000-Synthetic\n",
    "secret.stripe_key": "k = 'sk" + "_test_SyntheticTestOnly0000000000'\n",
    "secret.google_api_key": f'const k = "{GOOGLE[:-1]}";\n',
    "secret.jwt": f"token: {JWT.rsplit('.', 1)[0]}\n",
    "secret.generic_assignment": (
        f'password = "short"\napi_key = "aaaaaaaaaaaaaaaaaaaa"\nif password == "{GENERIC}": pass\n'
    ),
}


def _ids(hits: list[RawHit]) -> list[str]:
    return [h.rule_id for h in hits]


def test_every_secret_rule_is_in_the_table() -> None:
    for rule_id in TRUE_POSITIVES:
        rule = RULES[rule_id]
        assert rule.cwe == ("CWE-321" if rule_id == "secret.private_key" else "CWE-798")
        lowered = RULES[f"{rule_id}.test_path"]
        assert list(Severity).index(lowered.severity) == list(Severity).index(rule.severity) - 1
        assert "may be a placeholder" in lowered.plain
        assert lowered.plain.startswith(rule.plain) and lowered.cwe == rule.cwe
        for text in (*rule, *lowered):
            assert not re.search(r"\bsafe\b", str(text), re.I)
    assert RULES["secret.private_key"].severity is Severity.CRITICAL
    assert RULES["secret.aws_access_key"].severity is Severity.HIGH
    assert RULES["secret.jwt"].severity is Severity.MEDIUM
    assert RULES["secret.generic_assignment"].severity is Severity.MEDIUM


@pytest.mark.parametrize("rule_id", sorted(TRUE_POSITIVES))
def test_true_positive(rule_id: str) -> None:
    hits = scan_secrets("src/app.cfg", TRUE_POSITIVES[rule_id])
    assert rule_id in _ids(hits)
    assert all(h.rule_id == rule_id for h in hits)  # no other rule fires on it
    assert hits[0].line == 1
    if rule_id == "secret.github_token":
        assert [h.line for h in hits] == [1, 2]


@pytest.mark.parametrize("rule_id", sorted(NEAR_MISSES))
def test_near_miss(rule_id: str) -> None:
    assert scan_secrets("src/app.cfg", NEAR_MISSES[rule_id]) == []


def test_mask() -> None:
    assert mask(AWS) == "AKIA... (20 chars)"
    assert mask("ab\u202ecd" + "x" * 10) == "ab?c... (15 chars)"  # no bidi or control chars
    assert mask("abcdef") == "abc... (6 chars)"  # a short value never shows in full


def test_snippet_never_contains_the_full_secret() -> None:
    secrets = (AWS, GITHUB, GITHUB_PAT, SLACK, STRIPE, GOOGLE, JWT, GENERIC)
    text = "".join(TRUE_POSITIVES.values())
    hits = scan_secrets("app.env", text)
    assert len(hits) == 9
    for h in hits:
        assert len(h.snippet) <= 40
        for s in (*secrets, "MIIsynthetic"):
            assert s not in h.snippet and s[:8] not in h.snippet


def test_placeholder_values_are_skipped() -> None:
    lines = [
        'password = "changeme-changeme"',
        'api_key = "your-api-key-example-here"',
        'secret = "xxxxxxxxxxxxxxxxxxxx"',
        'token = "<insert-real-token-here>"',
        'password = "${DB_PASSWORD_FROM_ENV}"',
        'secret = os.environ.get("APP_SECRET", "Synth3tic-default-9xQ")',
        'apiKey: "{{ secrets.SYNTHETIC_API_KEY }}"',
    ]
    assert scan_secrets("settings.py", "\n".join(lines)) == []


def test_test_paths_lower_the_rule() -> None:
    for path in ("tests/app.py", "a/fixtures/k.json", "examples/x.env", "docs/readme.md"):
        assert _ids(scan_secrets(path, TRUE_POSITIVES["secret.aws_access_key"])) == [
            "secret.aws_access_key.test_path"
        ]
    assert _ids(scan_secrets("src/contest.py", f'k = "{AWS}"')) == ["secret.aws_access_key"]


def test_ruby_test_paths_lower_the_rule() -> None:
    from tervon.engines.codebase.secrets import in_test_path

    for path in (
        "spec/models/user_spec.rb",
        "a/specs/x.rb",
        "lib/user_spec.rb",
        "lib/user_test.rb",
        "lib/test_user.rb",
        "lib/User_Spec.rb",
    ):
        assert in_test_path(path), path
    for path in ("lib/inspect.rb", "lib/spec.rb", "lib/user_spec.py", "lib/latest_user.rb"):
        assert not in_test_path(path), path
    assert _ids(scan_secrets("lib/a_spec.rb", f'k = "{AWS}"')) == [
        "secret.aws_access_key.test_path"
    ]


def test_crlf_line_numbers() -> None:
    text = f'a = 1\r\nb = 2\r\nkey = "{AWS}"\r\n\r\npassword = "{GENERIC}"\r\n'
    hits = scan_secrets("x.ini", text)
    assert [(h.rule_id, h.line) for h in hits] == [
        ("secret.aws_access_key", 3),
        ("secret.generic_assignment", 5),
    ]


def test_long_line_is_bounded() -> None:
    budget = Budget(60)
    line = f'k = "{AWS}" ' + "a" * 5_000_000 + f' late = "{AWS}"'
    t0 = time.perf_counter()
    hits = scan_secrets("x.js", f"{line}\nnext = '{GITHUB}'\n", budget)
    seconds = time.perf_counter() - t0
    print(f"\n[measured] 5 MB single line: {seconds:.3f} s")
    assert [(h.rule_id, h.line) for h in hits] == [
        ("secret.aws_access_key", 1),  # in the first MAX_LINE characters
        ("secret.github_token", 2),  # the line after is still scanned
    ]
    assert budget.skipped == {SkipReason.LONG_LINE: 1}
    assert MAX_LINE == 10_000 and seconds < 1


def _lines(unit: str) -> str:
    """About 1 MB of lines just under MAX_LINE, so the per-line cap does not hide the cost."""
    return (unit * (9_900 // len(unit)) + "\n") * 100


PATHOLOGICAL = {
    "aws": _lines("AKIA"),
    "aws_near": _lines("AKIA" + "A" * 15 + "-"),
    "github": _lines("ghp_"),
    "pat": _lines("github_pat_" + "a" * 300),
    "slack": _lines("xoxb-"),
    "stripe": _lines("sk_live_"),
    "google": _lines("AIza"),
    "jwt": _lines("eyJ" + "a" * 50 + "."),
    "jwt_runs": _lines("eyJ"),
    "pem": _lines("-----BEGIN "),
    "generic_keys": _lines("password"),
    "generic_assign": _lines('token="' + "a1" * 150),
    "generic_unclosed": _lines('api_key = "Synth3tic'),
    "generic_ops": _lines("secret:=:=>"),
    "spaces": _lines("secret" + " " * 100),
}


@pytest.mark.parametrize("name", sorted(PATHOLOGICAL))
def test_pathological_inputs_scan_in_linear_time(name: str) -> None:
    text = PATHOLOGICAL[name]
    t0 = time.perf_counter()
    scan_secrets("x.txt", text, Budget(60))
    seconds = time.perf_counter() - t0
    print(f"\n[measured] pathological {name} ({len(text)} chars): {seconds:.3f} s")
    assert seconds < 1


@pytest.mark.parametrize(
    ("raw", "shown"),
    [
        ("src/app.py", "src/app.py"),
        ("src\\win\\app.py", "src/win/app.py"),
        ("/etc/passwd", "etc/passwd"),
        ("C:\\Users\\x\\a.py", "Users/x/a.py"),
        ("../../a/./b.py", "a/b.py"),
        ("a/\u202egnp.py", "a/gnp.py"),  # right-to-left override dropped
        ("a/b\x00\x1b[31m\r\n.py", "a/b[31m.py"),  # NUL, ESC, CR, LF dropped
        ("a/\u200bzero\u2028width.py", "a/zerowidth.py"),
        ("", "(unnamed)"),
        ("../..", "(unnamed)"),
    ],
)
def test_display_path_sanitises_hostile_names(raw: str, shown: str) -> None:
    assert display_path(raw) == shown


def test_display_path_is_bounded() -> None:
    shown = display_path("d/" * 2000 + "end.py")
    assert len(shown) == 256 and shown.startswith("...") and shown.endswith("end.py")


def _zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _analyze(data: bytes) -> tuple[FindingData, ...]:
    return (
        CodebaseEngine().analyze(AnalysisInput(InputType.REPOSITORY, "repo.zip", data, ())).findings
    )


def test_engine_scans_every_text_file_and_sanitises_paths() -> None:
    aws = TRUE_POSITIVES["secret.aws_access_key"].encode()
    repo = {
        "src/app.py": b"x = 1\n" + aws,
        "deploy/config.yml": aws,  # not a supported language: still scanned
        "README": b"line\r\n" + aws,
        "requirements.txt": aws,
        "tests/conftest.py": aws,
        "node_modules/x/index.js": aws,  # vendor: not scanned
        "web/app.min.js": aws,  # minified: not scanned
        "img/logo.png": aws,  # binary by name: not scanned
        "data.bin2": b"\x00\x01" + aws,  # binary by content: not scanned
        "a/\u202eevil.txt": aws,
    }
    findings = _analyze(_zip(repo))
    hits = {(f.file_path, f.line_start, f.rule_id) for f in findings if f.file_path}
    assert hits == {
        ("src/app.py", 2, "secret.aws_access_key"),
        ("deploy/config.yml", 1, "secret.aws_access_key"),
        ("README", 2, "secret.aws_access_key"),
        ("requirements.txt", 1, "secret.aws_access_key"),
        ("tests/conftest.py", 1, "secret.aws_access_key.test_path"),
        ("a/evil.txt", 1, "secret.aws_access_key"),
    }
    for f in findings:
        if f.file_path:
            rule = RULES[f.rule_id or ""]
            assert (f.severity, f.plain, f.cwe, f.category) == (
                rule.severity,
                rule.plain,
                rule.cwe,
                rule.category,
            )
            assert f.evidence == "AKIA... (20 chars)" and f.line_end == f.line_start
            assert f.confidence is None
    inventory = next(f for f in findings if f.rule_id == "code.inventory").evidence
    assert "binary 2" in inventory


def test_kept_hits_per_pattern_per_file_are_capped_and_counted() -> None:
    budget = Budget(60)
    text = f'k = "{AWS}"\n' * (MAX_HITS + 7)
    hits = scan_secrets("x.env", text, budget)
    assert len(hits) == MAX_HITS and {h.rule_id for h in hits} == {"secret.aws_access_key"}
    assert budget.skipped == {SkipReason.SECRET_CAP: 7}  # candidates never examined


def test_decoys_do_not_hide_a_real_secret() -> None:
    budget = Budget(60)
    decoys = "".join(f'password = "changeme-placeholder-{i}"\n' for i in range(60))
    hits = scan_secrets("x.env", decoys + f'password = "{GENERIC}"\n', budget)
    assert [(h.rule_id, h.line) for h in hits] == [("secret.generic_assignment", 61)]
    assert not budget.skipped


def test_examined_candidates_are_bounded_and_counted() -> None:
    budget = Budget(60)
    decoys = 'password = "changeme-placeholder"\n' * (MAX_EXAMINED + 5)
    assert scan_secrets("x.env", decoys + f'password = "{GENERIC}"\n', budget) == []
    assert budget.skipped == {SkipReason.SECRET_CAP: 6}  # 5 decoys and the real one


def test_two_distinct_secrets_on_one_line_are_both_reported() -> None:
    hits = scan_secrets("x.env", f'a = "{AWS}"; b = "{AWS[:-1]}Z"\n')
    assert [(h.rule_id, h.line) for h in hits] == [("secret.aws_access_key", 1)] * 2


def _hostile_secret_repository() -> bytes:
    """Worst case for the scanner: 50 files of 1 MB, every line a candidate match."""
    body = (f'api_key = "aaaaaaaaaaaaaaaa" k = "{AWS}"\n' * 25_000)[:999_999].encode()
    return _zip({f"src/f{i:02d}.yml": body for i in range(50)})


def test_hostile_secret_repository_fits_the_deadline() -> None:
    data = _hostile_secret_repository()
    t0 = time.perf_counter()
    findings = _analyze(data)
    seconds = time.perf_counter() - t0
    print(f"\n[measured] {sys.platform} in-process, 50 x 1 MB candidate lines: {seconds:.2f} s")
    truncated = next(f for f in findings if f.rule_id == "code.truncated").evidence
    assert "deadline" not in truncated and seconds < 10


@pytest.mark.skipif(sys.platform != "linux", reason="strict isolation is only enforced on Linux")
def test_hostile_secret_repository_in_strict_child() -> None:
    result = run_isolated(
        "t_codebase_measured",
        AnalysisInput(InputType.REPOSITORY, "repo.zip", _hostile_secret_repository(), ()),
        30,
        512 * 1_000_000,
        "strict",
        extra_modules=("tests.engines.codebase.parser_engines",),
    )
    stats = json.loads(result.findings[0].evidence)
    print(
        f"\n[measured] {sys.platform} strict 512 MB, 50 x 1 MB of candidate lines: "
        f"engine {stats['seconds']:.2f} s, peak RSS {stats['rss_peak'] / 1_000_000:.1f} MB"
    )
    assert "deadline" not in stats["findings"]["code.truncated"]
    assert stats["seconds"] < 20
