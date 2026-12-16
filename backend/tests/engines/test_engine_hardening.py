import math
import subprocess
import sys
from pathlib import Path

import pytest

from tervon.db.models import SEVERITIES as DB_SEVERITIES
from tervon.db.models import Finding
from tervon.engines.base import AnalysisInput, EngineResult, FindingData, Severity
from tervon.engines.registry import clear_registry, is_registered, register
from tervon.intake.indicators import Indicator, IndicatorKind
from tervon.intake.types import InputType
from tervon.limits import (
    FINDING_LIMITS,
    MAX_EVIDENCE_CHARS,
    MAX_EXPLANATION_CHARS,
    MAX_REMEDIATION_CHARS,
    SEVERITIES,
)

BACKEND_DIR = Path(__file__).resolve().parents[2]
IND = Indicator(IndicatorKind.DOMAIN, "a.test")


def _f(**kw: object) -> FindingData:
    base: dict[str, object] = {
        "category": "c",
        "severity": Severity.INFO,
        "evidence": "e",
        "explanation": "x",
        "remediation": "r",
    }
    return FindingData(**(base | kw))  # type: ignore[arg-type]


def test_importing_engines_does_not_load_sqlalchemy() -> None:
    code = (
        "import tervon.engines, sys; "
        "assert not any(m == 'sqlalchemy' or m.startswith('sqlalchemy.') for m in sys.modules)"
    )
    done = subprocess.run(
        [sys.executable, "-c", code], cwd=BACKEND_DIR, capture_output=True, text=True
    )
    assert done.returncode == 0, done.stderr


def test_db_columns_use_shared_limits() -> None:
    assert DB_SEVERITIES is SEVERITIES or DB_SEVERITIES == SEVERITIES
    for name, limit in FINDING_LIMITS.items():
        assert Finding.__table__.c[name].type.length == limit  # type: ignore[attr-defined]
    assert set(FINDING_LIMITS) == {
        "category",
        "cwe",
        "prediction",
        "file_path",
        "rule_id",
        "engine",
        "engine_version",
    }
    assert tuple(s.value for s in Severity) == SEVERITIES


@pytest.mark.parametrize("bad", [True, False, math.nan, math.inf, -math.inf, "0.5"])
def test_bad_confidence_rejected(bad: object) -> None:
    with pytest.raises(ValueError, match="confidence"):
        _f(confidence=bad)


def test_int_confidence_accepted() -> None:
    assert _f(confidence=1).confidence == 1


@pytest.mark.parametrize("field", ["line_start", "line_end"])
@pytest.mark.parametrize("bad", [True, 1.0, 2**31, "3"])
def test_bad_line_numbers_rejected(field: str, bad: object) -> None:
    with pytest.raises(ValueError, match=field):
        _f(**{field: bad})


def test_max_line_number_accepted() -> None:
    assert _f(line_start=2**31 - 1, line_end=2**31 - 1).line_end == 2**31 - 1


def test_severity_string_coerced_and_bogus_rejected() -> None:
    f = _f(severity="HIGH")
    assert f.severity is Severity.HIGH
    with pytest.raises(ValueError, match="severity"):
        _f(severity="SCARY")
    with pytest.raises(ValueError, match="severity"):
        _f(severity=3)


def test_lists_normalised_to_hashable_tuples() -> None:
    item = AnalysisInput(InputType.URL, None, b"", [IND])  # type: ignore[arg-type]
    assert item.indicators == (IND,)
    result = EngineResult([_f()], [IND])  # type: ignore[arg-type]
    assert isinstance(result.findings, tuple)
    assert isinstance(result.indicators, tuple)
    hash(item)
    hash(result)


def test_wrong_tuple_types_rejected() -> None:
    with pytest.raises(TypeError, match="indicators"):
        AnalysisInput(InputType.URL, None, b"", {IND})  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="indicators"):
        AnalysisInput(InputType.URL, None, b"", ("x",))  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="findings"):
        EngineResult((IND,), ())  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="indicators"):
        EngineResult((), (_f(),))  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="findings"):
        EngineResult("abc", ())  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("field", "limit"),
    [
        ("evidence", MAX_EVIDENCE_CHARS),
        ("explanation", MAX_EXPLANATION_CHARS),
        ("remediation", MAX_REMEDIATION_CHARS),
    ],
)
def test_text_limits(field: str, limit: int) -> None:
    _f(**{field: "x" * limit})
    with pytest.raises(ValueError, match=field) as exc:
        _f(**{field: "SECRET" * limit})
    assert "SECRET" not in str(exc.value)


@pytest.mark.parametrize("field", ["category", "evidence"])
def test_empty_required_text_rejected(field: str) -> None:
    with pytest.raises(ValueError, match=field):
        _f(**{field: ""})
    with pytest.raises(ValueError, match=field):
        _f(**{field: 5})


class _E:
    name = "e1"
    version = "1"
    input_types = frozenset({InputType.URL})

    def analyze(self, item: AnalysisInput) -> EngineResult:
        return EngineResult((), ())


def _make(**kw: object) -> object:
    e = _E()
    for k, v in kw.items():
        setattr(e, k, v)
    return e


@pytest.mark.parametrize(
    ("attrs", "exc"),
    [
        ({"name": ""}, ValueError),
        ({"name": "x" * 65}, ValueError),
        ({"name": 5}, ValueError),
        ({"version": ""}, ValueError),
        ({"version": "1" * 33}, ValueError),
        ({"input_types": frozenset()}, ValueError),
        ({"input_types": {InputType.URL}}, TypeError),
        ({"input_types": frozenset({"url"})}, TypeError),
        ({"analyze": None}, TypeError),
    ],
)
def test_register_validates_engine(attrs: dict[str, object], exc: type[Exception]) -> None:
    clear_registry()
    with pytest.raises(exc):
        register(_make(**attrs))  # type: ignore[arg-type]
    assert not is_registered("e1")


def test_is_registered() -> None:
    clear_registry()
    assert not is_registered("e1")
    register(_E())
    assert is_registered("e1")


def test_importing_worker_does_not_load_web_framework() -> None:
    code = (
        "import tervon.workers.main, sys; "
        "assert not any(m.split('.')[0] in ('fastapi', 'starlette') for m in sys.modules)"
    )
    done = subprocess.run(
        [sys.executable, "-c", code], cwd=BACKEND_DIR, capture_output=True, text=True
    )
    assert done.returncode == 0, done.stderr
