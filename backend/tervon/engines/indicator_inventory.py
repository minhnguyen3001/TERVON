"""Counts the indicators found in an input. An inventory, not a verdict."""

from collections import Counter

from tervon.engines.base import AnalysisInput, EngineResult, FindingData, Severity
from tervon.intake.types import InputType


class IndicatorInventoryEngine:
    name = "indicator_inventory"
    version = "0.1.0"
    input_types = frozenset(InputType)

    def analyze(self, item: AnalysisInput) -> EngineResult:
        counts = Counter(str(i.kind) for i in item.indicators)
        evidence = "; ".join(f"{k}: {counts[k]}" for k in sorted(counts)) or "No indicators found."
        finding = FindingData(
            category="indicator-inventory",
            severity=Severity.INFO,
            evidence=evidence,
            explanation=(
                "This is an inventory of the indicators (links, domains, addresses, hashes, "
                "file names) found in the input. It is not a threat assessment."
            ),
            remediation="No action required.",
        )
        return EngineResult(findings=(finding,), indicators=())
