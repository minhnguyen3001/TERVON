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
        "No source file in a supported language was analysed, so TERVON can tell you little "
        "about this code.",
    ),
    "code.truncated": Rule(
        Severity.INFO,
        None,
        "code",
        "Some files were skipped or only partly read. Counts are in the evidence, by reason: "
        "vendor and minified files (not read); deadline, file_too_large and parse_limit files "
        "(past a time, size or parse limit); parse_error files (read with syntax errors); "
        "long_line lines (scanned for secrets only in their first 10,000 characters); "
        "secret_cap possible secrets (matches in one file past the per-file limit, never "
        "examined, so some may be secrets); finding_cap findings (found but not listed, past "
        "the limit of listed findings).",
        _SUMMARY_FIX,
        "TERVON did not fully check some files or lines, or did not list every finding: some "
        "parts were past a size, time or count limit.",
    ),
}


_SECRET_FIX = (
    "Treat it as exposed: revoke or rotate it, remove it from the code and its history, and load "
    "it at run time from a secret store or an environment variable."
)


def _secret(severity: Severity, what: str, cwe: str = "CWE-798") -> Rule:
    return Rule(
        severity,
        cwe,
        "secrets",
        f"What looks like {what} is written in the file. Anyone who can read the repository, "
        "or any copy of it, can use it. TERVON did not test whether it works.",
        _SECRET_FIX,
        f"TERVON found what looks like {what} written in the code.",
    )


_SECRETS = {
    "secret.private_key": _secret(Severity.CRITICAL, "a private key", "CWE-321"),
    "secret.aws_access_key": _secret(Severity.HIGH, "an AWS access key"),
    "secret.github_token": _secret(Severity.HIGH, "a GitHub token"),
    "secret.slack_token": _secret(Severity.HIGH, "a Slack token"),
    "secret.stripe_key": _secret(Severity.HIGH, "a live Stripe secret key"),
    "secret.google_api_key": _secret(Severity.HIGH, "a Google API key"),
    "secret.jwt": _secret(Severity.MEDIUM, "a JSON Web Token"),
    "secret.generic_assignment": _secret(
        Severity.MEDIUM, "a password, token or API key set to a fixed value"
    ),
}
_ONE_LOWER = dict(zip(list(Severity)[1:], list(Severity)[:-1], strict=True))
_IN_TEST_PATH = " It is in a test, fixture, example or docs folder, so it may be a placeholder."

RULES |= _SECRETS
# The lowered twin the engine picks for a file under a test, fixture, example or docs folder
# (secrets.py adds the suffix); pinned like any other rule.
RULES |= {
    f"{rule_id}.test_path": rule._replace(
        severity=_ONE_LOWER[rule.severity], plain=rule.plain + _IN_TEST_PATH
    )
    for rule_id, rule in _SECRETS.items()
}
