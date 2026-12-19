"""The verdict shown for a finished analysis, and what TERVON did not check.

Never says "safe" except in the negated NO_RULE_MATCHED sentence. Fixed vocabulary only.
"""

from collections.abc import Sequence
from typing import Literal

from tervon.intake.types import InputType

Verdict = Literal["dangerous", "suspicious", "no_rule_matched"]

NO_RULE_MATCHED = "No rule matched. TERVON cannot prove something is safe."
_DID_NOT_CHECK = (
    "Whether the page or link is live",
    "The sender's or site's reputation",
    "Threat-feed listings",
    "The contents of attachments and documents",
    "Anything inside code repositories",
)
SKIPPED = "Parts of this input that were past a size or nesting limit"
SKIP_RULES = ("email.truncated", "engine.truncated")
_NOT_ANALYSED = "Phishing in this input type is not analysed yet"
_NOT_ANALYSED_TYPES = (InputType.REPOSITORY, InputType.NETWORK_CAPTURE)


def verdict(findings: Sequence[tuple[str, str]]) -> Verdict:
    """From (engine, severity) pairs. The indicator inventory only lists, it never judges."""
    severities = [s for engine, s in findings if engine != "indicator_inventory"]
    if any(s in ("HIGH", "CRITICAL") for s in severities):
        return "dangerous"
    if "MEDIUM" in severities or severities.count("LOW") >= 2:
        return "suspicious"
    return "no_rule_matched"


def did_not_check(input_type: str, skipped: bool = False) -> tuple[str, ...]:
    """`skipped`: a finding says part of the input was past a limit (SKIP_RULES)."""
    lines = (
        (*_DID_NOT_CHECK, _NOT_ANALYSED) if input_type in _NOT_ANALYSED_TYPES else _DID_NOT_CHECK
    )
    return (*lines, SKIPPED) if skipped else lines
