"""Phishing engine: fixed rules over the links, email headers, MIME parts and HTML of an input.
No network, no database.

Links come from the indicators extract_indicators already found (bounded), the submitted URL
itself, and email bodies and hrefs (email_rules.py); javascript: and data:
links, which that extractor does not collect, are found by a separate linear scan of the same
bounded text head. Email and HTML rules are in email_rules.py, page-feature rules in
page_rules.py. Findings carry a rule id, fixed
plain text and the offending value as evidence; confidence stays None (rules, not a model).
"""

from collections.abc import Iterator

from tervon.engines.base import AnalysisInput, EngineResult, FindingData, Severity
from tervon.engines.phishing.email_rules import MAX_LINKS, TRUNCATED, email_html_rules
from tervon.engines.phishing.links import url_rules
from tervon.engines.phishing.page_rules import page_rules
from tervon.engines.phishing.rules import REMEDIATION, RULES
from tervon.intake.indicators import SCAN_BYTES, IndicatorKind, decode_text
from tervon.intake.types import InputType

MAX_FINDINGS = 200
_RANK = {severity: rank for rank, severity in enumerate(Severity)}  # INFO lowest
_MAX_EVIDENCE = 2048
_QUOTES = str.maketrans({c: " " for c in "<>\"'`\x00"})


class PhishingEngine:
    name = "phishing"
    version = "0.1.0"
    input_types = frozenset(
        {InputType.URL, InputType.EMAIL, InputType.DOCUMENT, InputType.FILE, InputType.PAGE}
    )

    def analyze(self, item: AnalysisInput) -> EngineResult:
        # Collect every hit (bounded: <=2000 URLs x 12 rules, script links capped below), then keep
        # the most severe, so low-severity padding can never push a HIGH finding out of the list.
        hits: dict[tuple[str, str], None] = {}  # (rule id, offending value), first-seen order
        urls = dict.fromkeys(i.value for i in item.indicators if i.kind == IndicatorKind.URL)
        email_hits, body_links = email_html_rules(item)
        urls.update(dict.fromkeys(body_links[:MAX_LINKS]))
        if item.input_type is InputType.URL:  # checked even when extraction dropped it
            urls.setdefault(decode_text(item.data[:SCAN_BYTES]).strip())
        page_hits: list[tuple[str, str]] = []
        if item.input_type is InputType.PAGE:  # the page URL is checked even if not http(s)
            page_hits, page_url = page_rules(item.data)
            if page_url:
                urls.setdefault(page_url)
        for url in urls:
            hits.update(dict.fromkeys((rule, url) for rule in url_rules(url)))
        hits.update(dict.fromkeys(email_hits))
        hits.update(dict.fromkeys(page_hits))
        scripts: dict[tuple[str, str], None] = {}
        for token in _script_links(item.data):
            scripts.setdefault(("url.script_scheme", token))
            if len(scripts) > MAX_FINDINGS:  # all one severity; more could never be listed
                break
        hits.update(scripts)
        ranked = sorted(hits, key=lambda hit: -_RANK[RULES[hit[0]].severity])  # stable
        kept = ranked[:MAX_FINDINGS]
        findings = [_finding(rule, value) for rule, value in kept]
        if len(hits) > MAX_FINDINGS:
            if TRUNCATED in hits and TRUNCATED not in kept:  # skipped content must stay visible
                findings.append(_finding(*TRUNCATED))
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
    for token in decode_text(data[:SCAN_BYTES]).translate(_QUOTES).split():
        low = token.lower()
        for scheme in ("javascript:", "data:"):
            i = low.find(scheme)
            if i < 0 or (i > 0 and low[i - 1] != "="):
                continue
            rest = low[i + len(scheme) :]
            if rest and (scheme == "javascript:" or "/" in rest.split(",")[0].split(";")[0]):
                yield token[i:]
