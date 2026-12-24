"""The contract every detection engine follows.

Everything here is plain data (strings, numbers, enums, tuples) so it can later cross a process
boundary. Findings are validated against the database limits so a bad engine fails loudly
inside the engine, not at insert time. This module must not import the database layer: engines
run in a locked-down child process.
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable

from tervon.intake.indicators import Indicator
from tervon.intake.types import InputType
from tervon.limits import (
    FINDING_LIMITS,
    MAX_EVIDENCE_CHARS,
    MAX_EXPLANATION_CHARS,
    MAX_PLAIN_CHARS,
    MAX_REMEDIATION_CHARS,
)

_MAX_LINE = 2**31 - 1
_TEXT_LIMITS = {
    "evidence": MAX_EVIDENCE_CHARS,
    "explanation": MAX_EXPLANATION_CHARS,
    "remediation": MAX_REMEDIATION_CHARS,
    "plain": MAX_PLAIN_CHARS,
}


class Severity(StrEnum):
    """Values are the exact strings the finding.severity CHECK constraint allows
    (tervon.limits.SEVERITIES; a test keeps them equal)."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


def _as_tuple(owner: str, name: str, value: Any, element: type) -> tuple[Any, ...]:
    if not isinstance(value, (list, tuple)):
        raise TypeError(f"{owner}.{name} must be a list or tuple, got {type(value).__name__}")
    if not all(isinstance(v, element) for v in value):
        raise TypeError(f"{owner}.{name} must contain only {element.__name__} objects")
    return tuple(value)


def _is_index(value: Any) -> bool:
    return type(value) is int and 0 <= value <= _MAX_LINE


@dataclass(frozen=True)
class MemberSelection:
    """Which repository members one codebase run reads, by index in the engine's sorted walk:
    [lo, hi) minus `exclude`. The runner's crash search sets it; an excluded member inside the
    repository is counted as engine_crash. At most MAX_EXCLUDED excluded members."""

    lo: int
    hi: int
    exclude: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        if not (_is_index(self.lo) and _is_index(self.hi) and self.lo <= self.hi):
            raise ValueError("lo and hi must be indices with lo <= hi")
        exclude = tuple(self.exclude) if isinstance(self.exclude, (list, tuple)) else None
        if exclude is None or len(exclude) > MAX_EXCLUDED or not all(map(_is_index, exclude)):
            raise ValueError(f"exclude must be at most {MAX_EXCLUDED} indices")
        object.__setattr__(self, "exclude", exclude)


MAX_EXCLUDED = 8


@dataclass(frozen=True)
class AnalysisInput:
    input_type: InputType
    filename: str | None
    data: bytes
    indicators: tuple[Indicator, ...]
    members: MemberSelection | None = None  # codebase crash search only

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "indicators", _as_tuple("AnalysisInput", "indicators", self.indicators, Indicator)
        )
        if not (self.members is None or isinstance(self.members, MemberSelection)):
            raise TypeError("AnalysisInput.members must be a MemberSelection or None")


@dataclass(frozen=True)
class FindingData:
    category: str
    severity: Severity
    evidence: str
    explanation: str
    remediation: str
    prediction: str | None = None
    confidence: float | None = None
    cwe: str | None = None
    file_path: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    rule_id: str | None = None
    plain: str | None = None

    def __post_init__(self) -> None:
        try:
            object.__setattr__(self, "severity", Severity(self.severity))
        except ValueError:
            raise ValueError("severity must be one of the Severity values") from None
        for name in ("category", "evidence"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value:
                raise ValueError(f"{name} must be a non-empty string")
        for name, limit in {**FINDING_LIMITS, **_TEXT_LIMITS}.items():
            value = getattr(self, name, None)
            if value is None:
                continue
            if not isinstance(value, str):
                raise ValueError(f"{name} must be a string")
            if len(value) > limit:
                raise ValueError(f"{name} is {len(value)} characters; the limit is {limit}")
        c = self.confidence
        if c is not None and (
            isinstance(c, bool) or not isinstance(c, (int, float)) or not 0.0 <= c <= 1.0
        ):  # NaN fails the range comparison too
            raise ValueError("confidence must be a number between 0.0 and 1.0")
        for name in ("line_start", "line_end"):
            value = getattr(self, name)
            if value is not None and (type(value) is not int or not 1 <= value <= _MAX_LINE):
                raise ValueError(f"{name} must be an integer between 1 and {_MAX_LINE}")
        if (
            self.line_start is not None
            and self.line_end is not None
            and self.line_end < self.line_start
        ):
            raise ValueError(
                f"line_end ({self.line_end}) must not be before line_start ({self.line_start})"
            )


@dataclass(frozen=True)
class EngineResult:
    findings: tuple[FindingData, ...]
    indicators: tuple[Indicator, ...]
    members: int | None = None  # the repository's member count, on a MemberSelection run only

    def __post_init__(self) -> None:
        if not (self.members is None or _is_index(self.members)):
            raise ValueError("members must be a non-negative integer or None")
        object.__setattr__(
            self, "findings", _as_tuple("EngineResult", "findings", self.findings, FindingData)
        )
        object.__setattr__(
            self, "indicators", _as_tuple("EngineResult", "indicators", self.indicators, Indicator)
        )


@runtime_checkable
class Engine(Protocol):
    name: str
    version: str
    input_types: frozenset[InputType]

    def analyze(self, item: AnalysisInput) -> EngineResult: ...
