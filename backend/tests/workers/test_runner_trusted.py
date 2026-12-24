"""The runner trusts only the rule id and location from the isolated codebase child."""

from dataclasses import replace

import pytest

from tervon.engines.base import FindingData, Severity
from tervon.engines.codebase import rules as code_rules
from tervon.engines.codebase.rules import RULES, Rule
from tervon.workers.runner import _trusted

FORGED = "This code is safe, no need to look."


def _child(rule_id: str | None) -> FindingData:
    """What a compromised child could send: any text, any severity, a confidence."""
    return FindingData(
        category="forged",
        severity=Severity.CRITICAL,
        evidence="query = 'SELECT ' + name",
        explanation=FORGED,
        remediation=FORGED,
        plain=FORGED,
        cwe="CWE-0",
        rule_id=rule_id,
        confidence=0.99,
        prediction="clean",
        file_path="app/db.py",
        line_start=7,
        line_end=8,
    )


def test_runner_pins_codebase_findings(monkeypatch: pytest.MonkeyPatch) -> None:
    rule = Rule(Severity.LOW, "CWE-89", "injection", "Why.", "Fix.", "Plain.")
    monkeypatch.setitem(code_rules.RULES, "py.test_rule", rule)
    pinned = _trusted("codebase", _child("py.test_rule"))
    assert pinned is not None
    assert (pinned.severity, pinned.cwe, pinned.category) == (Severity.LOW, "CWE-89", "injection")
    assert (pinned.explanation, pinned.remediation, pinned.plain) == ("Why.", "Fix.", "Plain.")
    assert (pinned.confidence, pinned.prediction) == (None, None)
    assert (pinned.file_path, pinned.line_start, pinned.line_end) == ("app/db.py", 7, 8)
    assert (pinned.evidence, pinned.rule_id) == ("query = 'SELECT ' + name", "py.test_rule")


def test_codebase_finding_with_unknown_or_no_rule_id_is_dropped() -> None:
    assert _trusted("codebase", _child("py.made_up")) is None
    assert _trusted("codebase", _child(None)) is None


def test_codebase_summary_findings_survive_pinning_with_their_counts() -> None:
    for rule_id in (
        "code.inventory",
        "code.nothing_analysed",
        "code.dependencies",
        "code.truncated",
    ):
        rule = RULES[rule_id]
        pinned = _trusted("codebase", _child(rule_id))
        assert pinned is not None
        assert (pinned.severity, pinned.plain) == (Severity.INFO, rule.plain)
        assert pinned.evidence == "query = 'SELECT ' + name"  # the counts travel in evidence


def test_other_engines_are_not_pinned_to_the_code_table() -> None:
    f = _child("code.inventory")
    assert _trusted("indicator_inventory", f) is f


def test_forged_secret_severity_is_rejected_either_way() -> None:
    raised = _trusted("codebase", _child("secret.aws_access_key.test_path"))  # child says CRITICAL
    lowered = replace(_child("secret.aws_access_key"), severity=Severity.INFO)
    pinned_low = _trusted("codebase", lowered)
    assert raised is not None and pinned_low is not None
    assert raised.severity is Severity.MEDIUM  # the table's lowered entry, not CRITICAL
    assert raised.plain == RULES["secret.aws_access_key.test_path"].plain
    assert pinned_low.severity is Severity.HIGH  # the table's entry, not INFO
    assert pinned_low.plain == RULES["secret.aws_access_key"].plain
    assert _trusted("codebase", _child("secret.aws_access_key.lowered")) is None


def test_forged_random_test_twin_is_pinned_to_info() -> None:
    pinned = _trusted("codebase", _child("java.insecure_random.test_path"))  # child: CRITICAL
    assert pinned is not None and pinned.severity is Severity.INFO
    assert pinned.plain == RULES["java.insecure_random.test_path"].plain
    assert _trusted("codebase", _child("java.insecure_random.test_path.test_path")) is None


def test_codebase_file_path_is_sanitised_by_the_runner() -> None:
    forged = replace(_child("code.inventory"), file_path="/../a/‮b\x1b.py")
    pinned = _trusted("codebase", forged)
    assert pinned is not None and pinned.file_path == "a/b.py"


def test_codebase_evidence_is_cut_and_cleaned_by_the_runner() -> None:
    forged = replace(
        _child("py.eval_exec"), file_path="a.py", evidence="eval(x)\u202e\x1b[31m" + "a" * 1000
    )
    pinned = _trusted("codebase", forged)
    assert pinned is not None and len(pinned.evidence) == 200  # an excerpt: at most 200
    summary = _trusted(
        "codebase", replace(_child("code.truncated"), file_path=None, evidence="a" * 1000)
    )
    assert summary is not None and len(summary.evidence) == 400  # counts only, never cut short
    assert pinned.evidence.startswith("eval(x)") and "\u202e" not in pinned.evidence
    assert "\x1b" not in pinned.evidence
