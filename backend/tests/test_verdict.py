import pytest

from tervon.intake.types import InputType
from tervon.verdict import NO_RULE_MATCHED, did_not_check, verdict

P = "phishing"


@pytest.mark.parametrize(
    ("findings", "expected"),
    [
        ([], "no_rule_matched"),
        ([(P, "INFO")], "no_rule_matched"),
        ([(P, "LOW")], "no_rule_matched"),
        ([(P, "LOW"), (P, "INFO")], "no_rule_matched"),
        ([(P, "LOW"), (P, "LOW")], "suspicious"),
        ([(P, "MEDIUM")], "suspicious"),
        ([(P, "HIGH")], "dangerous"),
        ([(P, "CRITICAL")], "dangerous"),
        ([(P, "MEDIUM"), (P, "HIGH")], "dangerous"),
        ([(P, "LOW"), ("other", "LOW")], "suspicious"),
    ],
)
def test_verdict_thresholds(findings: list[tuple[str, str]], expected: str) -> None:
    assert verdict(findings) == expected


def test_inventory_findings_never_change_verdict() -> None:
    inv = "indicator_inventory"
    assert verdict([(inv, "CRITICAL"), (inv, "HIGH"), (inv, "MEDIUM")]) == "no_rule_matched"
    assert verdict([(inv, "CRITICAL"), (P, "LOW")]) == "no_rule_matched"
    assert verdict([(inv, "LOW"), (P, "LOW")]) == "no_rule_matched"


def test_did_not_check_vocabulary_per_input_type() -> None:
    base = (
        "Whether the page or link is live",
        "The sender's or site's reputation",
        "Threat-feed listings",
        "The contents of attachments and documents",
        "Anything inside code repositories",
    )
    extra = "Phishing in this input type is not analysed yet"
    for t in InputType:
        expected = base + (
            (extra,) if t in (InputType.REPOSITORY, InputType.NETWORK_CAPTURE) else ()
        )
        assert did_not_check(t.value) == expected


def test_only_the_negated_sentence_may_contain_safe() -> None:
    assert "safe" not in NO_RULE_MATCHED.replace("cannot prove something is safe", "").lower()
    for t in InputType:
        assert not any("safe" in line.lower() for line in did_not_check(t.value))


def test_did_not_check_mentions_skipped_parts_only_when_flagged() -> None:
    line = "Parts of this input that were past a size or nesting limit"
    assert line not in did_not_check("email")
    assert did_not_check("email", skipped=True)[-1] == line
    assert "safe" not in line.lower()
