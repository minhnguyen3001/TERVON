import importlib
from dataclasses import FrozenInstanceError

import pytest

import tervon.engines
from tervon.db.models import SEVERITIES
from tervon.engines.base import AnalysisInput, Engine, EngineResult, FindingData, Severity
from tervon.engines.indicator_inventory import IndicatorInventoryEngine
from tervon.engines.registry import clear_registry, engines_for, get_engine, register
from tervon.intake.indicators import Indicator, IndicatorKind
from tervon.intake.types import InputType


class FakeEngine:
    version = "1.0.0"

    def __init__(self, name: str, input_types: frozenset[InputType]) -> None:
        self.name = name
        self.input_types = input_types

    def analyze(self, item: AnalysisInput) -> EngineResult:
        return EngineResult(findings=(), indicators=())


def _item(indicators: tuple[Indicator, ...] = ()) -> AnalysisInput:
    return AnalysisInput(InputType.FILE, "a.txt", b"x", indicators)


def _finding(**kw: object) -> FindingData:
    base: dict[str, object] = {
        "category": "c",
        "severity": Severity.INFO,
        "evidence": "e",
        "explanation": "x",
        "remediation": "r",
    }
    return FindingData(**(base | kw))  # type: ignore[arg-type]


def test_registering_engine_makes_it_routable() -> None:
    clear_registry()
    eng = FakeEngine("fake", frozenset({InputType.EMAIL}))
    register(eng)
    assert engines_for(InputType.EMAIL) == [eng]
    assert get_engine("fake") is eng


def test_duplicate_name_rejected() -> None:
    clear_registry()
    register(FakeEngine("fake", frozenset({InputType.EMAIL})))
    with pytest.raises(ValueError, match="fake"):
        register(FakeEngine("fake", frozenset({InputType.URL})))


def test_unregistered_type_returns_empty_list() -> None:
    clear_registry()
    register(FakeEngine("fake", frozenset({InputType.EMAIL})))
    assert engines_for(InputType.NETWORK_CAPTURE) == []


def test_engines_for_returns_registration_order() -> None:
    clear_registry()
    names = ["c", "a", "b"]
    for n in names:
        register(FakeEngine(n, frozenset({InputType.URL})))
    assert [e.name for e in engines_for(InputType.URL)] == names


def test_get_engine_unknown_name_raises() -> None:
    clear_registry()
    with pytest.raises(KeyError, match="nope"):
        get_engine("nope")


def test_severity_values_equal_db_constraint() -> None:
    assert tuple(s.value for s in Severity) == SEVERITIES


def test_builtin_engine_satisfies_protocol() -> None:
    assert isinstance(IndicatorInventoryEngine(), Engine)


def test_confidence_out_of_range_rejected() -> None:
    for bad in (-0.01, 1.01):
        with pytest.raises(ValueError, match="confidence"):
            _finding(confidence=bad)
    _finding(confidence=0.0)
    _finding(confidence=1.0)


def test_line_range_validated() -> None:
    with pytest.raises(ValueError, match="line_end"):
        _finding(line_start=5, line_end=4)
    with pytest.raises(ValueError, match="line_start"):
        _finding(line_start=0)
    with pytest.raises(ValueError, match="line_end"):
        _finding(line_end=0)
    _finding(line_start=5, line_end=5)


def test_field_lengths_validated() -> None:
    for field, limit in [
        ("category", 64),
        ("cwe", 32),
        ("prediction", 128),
        ("file_path", 1024),
        ("rule_id", 64),
        ("plain", 300),
    ]:
        _finding(**{field: "x" * limit})
        with pytest.raises(ValueError, match=field):
            _finding(**{field: "x" * (limit + 1)})


def test_rule_id_and_plain_default_to_none() -> None:
    f = _finding()
    assert (f.rule_id, f.plain) == (None, None)


def test_rule_id_over_64_chars_rejected() -> None:
    assert _finding(rule_id="x" * 64).rule_id == "x" * 64
    with pytest.raises(ValueError, match="rule_id"):
        _finding(rule_id="x" * 65)


def test_plain_over_300_chars_rejected() -> None:
    assert _finding(plain="x" * 300).plain == "x" * 300
    with pytest.raises(ValueError, match="plain"):
        _finding(plain="x" * 301)


def test_dataclasses_are_frozen() -> None:
    with pytest.raises(FrozenInstanceError):
        _finding().category = "z"  # type: ignore[misc]


def test_inventory_counts_match_indicators() -> None:
    inds = (
        Indicator(IndicatorKind.URL, "http://a.test/"),
        Indicator(IndicatorKind.DOMAIN, "a.test"),
        Indicator(IndicatorKind.DOMAIN, "b.test"),
        Indicator(IndicatorKind.DOMAIN, "c.test"),
        Indicator(IndicatorKind.URL, "http://b.test/"),
        Indicator(IndicatorKind.SHA256, "0" * 64),
    )
    result = IndicatorInventoryEngine().analyze(_item(inds))
    assert result.indicators == ()
    (finding,) = result.findings
    assert finding.category == "indicator-inventory"
    assert finding.severity is Severity.INFO
    assert finding.evidence == "domain: 3; sha256: 1; url: 2"
    assert finding.remediation == "No action required."
    assert "not a threat assessment" in finding.explanation


def test_inventory_finding_has_no_confidence() -> None:
    (finding,) = IndicatorInventoryEngine().analyze(_item()).findings
    assert finding.confidence is None
    assert finding.prediction is None


def test_inventory_evidence_deterministic_across_order() -> None:
    a = Indicator(IndicatorKind.URL, "http://a.test/")
    b = Indicator(IndicatorKind.DOMAIN, "a.test")
    c = Indicator(IndicatorKind.IPV4, "1.2.3.4")
    one = IndicatorInventoryEngine().analyze(_item((a, b, c))).findings[0].evidence
    two = IndicatorInventoryEngine().analyze(_item((c, a, b))).findings[0].evidence
    assert one == two


def test_inventory_handles_empty_indicators() -> None:
    (finding,) = IndicatorInventoryEngine().analyze(_item()).findings
    assert finding.evidence == "No indicators found."


def test_import_registers_builtin_once() -> None:
    clear_registry()
    tervon.engines.register_builtin_engines()
    tervon.engines.register_builtin_engines()
    importlib.reload(tervon.engines)
    names = [e.name for e in engines_for(InputType.EMAIL)]
    assert names == ["indicator_inventory", "phishing"]
    assert get_engine("indicator_inventory").version == "0.1.0"
    phishing = {InputType.URL, InputType.EMAIL, InputType.DOCUMENT, InputType.FILE, InputType.PAGE}
    for t in InputType:
        expected = ["indicator_inventory", "phishing"] if t in phishing else ["indicator_inventory"]
        expected += ["codebase"] if t is InputType.REPOSITORY else []
        assert [e.name for e in engines_for(t)] == expected
