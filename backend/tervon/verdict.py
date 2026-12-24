"""The verdict shown for a finished analysis, and what TERVON did not check.

Never says "safe" except in the negated NO_RULE_MATCHED sentence. Fixed vocabulary only.
"""

from collections.abc import Sequence
from typing import Literal

from tervon.intake.types import InputType

# Repositories get code wording ("findings", "review"), not phishing wording.
Verdict = Literal["dangerous", "suspicious", "findings", "review", "no_rule_matched"]

NO_RULE_MATCHED = "No rule matched. TERVON cannot prove something is safe."
_DID_NOT_CHECK = (
    "Whether the page or link is live",
    "The sender's or site's reputation",
    "Threat-feed listings",
    "The contents of attachments and documents",
    "Anything inside code repositories",
)
_CODE_DID_NOT_CHECK = (
    "Known vulnerabilities in dependencies",
    "Dependency files other than requirements.txt, package.json, go.mod and pom.xml, and "
    "requirements not pinned with ==",
    "How the code behaves when it runs",
    "Logic and design flaws",
    "Build and CI scripts",
    "Binary and generated files",
    "Anything past the size, time or file-count limits",
    "Files that made the code analyser stop (skipped and counted)",
    "Secrets past the first 10,000 characters of a line",
    "Encoded or split secrets",
    "Secrets in version-control history",
    "Files in build, dist, target and other vendored folders",
    "Code security rules for languages other than Python, JavaScript, TypeScript, Java, C, C++ "
    "and Go",
    "Code in .tsx, .vue and .svelte files and in scripts inside HTML files",
    "Values followed across lines, functions or files",
    "Renamed or indirect calls, star, relative, Java static and Go dot imports",
    "C and C++ macros (not expanded) and calls through function pointers",
)
SKIPPED = "Parts of this input that were past a size or nesting limit"
SKIP_RULES = ("email.truncated", "engine.truncated", "code.truncated")
_NOT_ANALYSED = "Phishing in this input type is not analysed yet"
_NOT_ANALYSED_TYPES = (InputType.NETWORK_CAPTURE,)


def verdict(findings: Sequence[tuple[str, str]], input_type: str = "email") -> Verdict:
    """From (engine, severity) pairs. The indicator inventory only lists, it never judges."""
    code = input_type == InputType.REPOSITORY
    severities = [s for engine, s in findings if engine != "indicator_inventory"]
    if any(s in ("HIGH", "CRITICAL") for s in severities):
        return "findings" if code else "dangerous"
    if code and "LOW" in severities:  # a listed code finding never sits beside "No rule matched"
        return "review"
    if "MEDIUM" in severities or severities.count("LOW") >= 2:
        return "review" if code else "suspicious"
    return "no_rule_matched"


def did_not_check(input_type: str, skipped: bool = False) -> tuple[str, ...]:
    """`skipped`: a finding says part of the input was past a limit (SKIP_RULES)."""
    lines: tuple[str, ...]
    if input_type == InputType.REPOSITORY:
        lines = _CODE_DID_NOT_CHECK
    elif input_type in _NOT_ANALYSED_TYPES:
        lines = (*_DID_NOT_CHECK, _NOT_ANALYSED)
    else:
        lines = _DID_NOT_CHECK
    return (*lines, SKIPPED) if skipped else lines
