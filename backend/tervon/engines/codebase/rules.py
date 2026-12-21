"""The single table of codebase rule ids, severities and fixed plain-words text.

The runner pins every codebase finding to this table by rule id (tervon.workers.runner._trusted):
the isolated child only picks the rule, the location and the evidence. Text here is fixed
vocabulary, never built from the analysed code. Security rules are added by later tasks; the
`code.*` summaries are the engine's own INFO findings (their counts go in the evidence).
"""

from typing import NamedTuple

from tervon.engines.base import Severity


class Rule(NamedTuple):
    severity: Severity
    cwe: str | None
    category: str
    explanation: str
    remediation: str
    plain: str


_SUMMARY_FIX = "No action needed; this is a summary of what TERVON read."

RULES: dict[str, Rule] = {
    "code.inventory": Rule(
        Severity.INFO,
        None,
        "code",
        "Files TERVON found in the repository, counted by kind.",
        _SUMMARY_FIX,
        "TERVON counted the files in this repository by kind.",
    ),
    "code.nothing_analysed": Rule(
        Severity.INFO,
        None,
        "code",
        "The repository had no source file in a supported language that TERVON could read "
        "within its limits.",
        _SUMMARY_FIX,
        "Nothing in this repository was analysed, so TERVON can tell you nothing about it.",
    ),
    "code.truncated": Rule(
        Severity.INFO,
        None,
        "code",
        "Some files were skipped or only partly read: vendored, minified, past a size, time or "
        "parse limit, or findings past the limit were dropped. Counts are in the evidence.",
        _SUMMARY_FIX,
        "TERVON did not fully check some files: they were vendored, minified or past a size, "
        "time or parse limit.",
    ),
}
