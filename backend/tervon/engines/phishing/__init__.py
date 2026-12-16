"""Phishing engine: fixed rules over the links in an input. No network, no database.

Links come from the indicators extract_indicators already found (bounded); javascript: and data:
links, which that extractor does not collect, are found by a separate linear scan of the same
bounded text head. Findings carry a rule id, fixed plain text and the offending value as evidence;
confidence stays None because these are rules, not a model.
"""

from collections.abc import Iterator

from tervon.engines.base import AnalysisInput, EngineResult, FindingData
from tervon.engines.phishing.links import url_rules
from tervon.engines.phishing.rules import REMEDIATION, RULES
from tervon.intake.indicators import _SCAN_BYTES, IndicatorKind, _decode
from tervon.intake.types import InputType

MAX_FINDINGS = 200
_MAX_EVIDENCE = 2048
_QUOTES = str.maketrans({c: " " for c in "<>\"'`\x00"})


class PhishingEngine:
    name = "phishing"
    version = "0.1.0"
    input_types = frozenset({InputType.URL, InputType.EMAIL, InputType.DOCUMENT, InputType.FILE})

    def analyze(self, item: AnalysisInput) -> EngineResult:
        hits: dict[tuple[str, str], None] = {}  # (rule id, offending value), first-seen order
        urls = (i.value for i in item.indicators if i.kind == IndicatorKind.URL)
        for value, rules in ((u, url_rules(u)) for u in urls):
            hits.update(dict.fromkeys((rule, value) for rule in rules))
            if len(hits) > MAX_FINDINGS:
                break
        for token in _script_links(item.data):
            if len(hits) > MAX_FINDINGS:
                break
            hits.setdefault(("url.script_scheme", token))
        findings = [_finding(rule, value) for rule, value in list(hits)[:MAX_FINDINGS]]
        if len(hits) > MAX_FINDINGS:
            findings.append(_finding("engine.truncated", f"More than {MAX_FINDINGS} findings."))
        return EngineResult(findings=tuple(findings), indicators=())


def _finding(rule_id: str, evidence: str) -> FindingData:
    rule = RULES[rule_id]
    return FindingData(
        category="phishing",
        severity=rule.severity,
        evidence=evidence[:_MAX_EVIDENCE],
        explanation=rule.explanation,
        remediation=REMEDIATION,
        rule_id=rule_id,
        plain=rule.plain,
    )


def _script_links(data: bytes) -> Iterator[str]:
    """javascript: and data:<type>/<subtype> links at a token start or right after `=`."""
    for token in _decode(data[:_SCAN_BYTES]).translate(_QUOTES).split():
        low = token.lower()
        for scheme in ("javascript:", "data:"):
            i = low.find(scheme)
            if i < 0 or (i > 0 and low[i - 1] != "="):
                continue
            rest = low[i + len(scheme) :]
            if rest and (scheme == "javascript:" or "/" in rest.split(",")[0].split(";")[0]):
                yield token[i:]
