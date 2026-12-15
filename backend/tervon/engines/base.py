"""The contract every detection engine follows.

Everything here is plain data (strings, numbers, enums, tuples) so it can later cross a process
boundary. Findings are validated against the database column limits so a bad engine fails loudly
inside the engine, not at insert time.
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol, runtime_checkable

from tervon.db.models import SEVERITIES, Finding
from tervon.intake.indicators import Indicator
from tervon.intake.types import InputType


class Severity(StrEnum):
    """Values are the exact strings the finding.severity CHECK constraint allows."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


assert tuple(s.value for s in Severity) == SEVERITIES  # fail at import if the DB list drifts

_LIMITS = {
    name: Finding.__table__.c[name].type.length  # type: ignore[attr-defined]
    for name in ("category", "cwe", "prediction", "file_path")
}


@dataclass(frozen=True)
class AnalysisInput:
    input_type: InputType
    filename: str | None
    data: bytes
    indicators: tuple[Indicator, ...]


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

    def __post_init__(self) -> None:
        if self.confidence is not None and not 0.0 <= self.confidence <= 1.0:
            raise ValueError(f"confidence must be between 0.0 and 1.0, got {self.confidence}")
        for name, limit in _LIMITS.items():
            value = getattr(self, name)
            if value is not None and len(value) > limit:
                raise ValueError(f"{name} is {len(value)} characters; the limit is {limit}")
        for name in ("line_start", "line_end"):
            value = getattr(self, name)
            if value is not None and value < 1:
                raise ValueError(f"{name} must be at least 1, got {value}")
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


@runtime_checkable
class Engine(Protocol):
    name: str
    version: str
    input_types: frozenset[InputType]

    def analyze(self, item: AnalysisInput) -> EngineResult: ...
