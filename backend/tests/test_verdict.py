import re

import pytest

from tervon.intake.types import InputType
from tervon.verdict import (
    NO_RULE_MATCHED,
    NOTHING_ANALYSED,
    NOTHING_ANALYSED_RULE,
    SKIP_RULES,
    did_not_check,
    verdict,
)

P = "phishing"


@pytest.mark.parametrize(
    ("findings", "expected"),
    [
        ([], "no_rule_matched"),
        ([(P, "INFO")], "no_rule_matched"),
        ([(P, "LOW")], "no_rule_matched"),
        ([(P, "LOW"), (P, "INFO")], "no_rule_matched"),
        ([(P, "LOW"), (P, "LOW")], "suspicious"),
        ([(P, "MEDIUM")], "suspicious"),
        ([(P, "HIGH")], "dangerous"),
        ([(P, "CRITICAL")], "dangerous"),
        ([(P, "MEDIUM"), (P, "HIGH")], "dangerous"),
        ([(P, "LOW"), ("other", "LOW")], "suspicious"),
    ],
)
def test_verdict_thresholds(findings: list[tuple[str, str]], expected: str) -> None:
    assert verdict(findings) == expected


def test_inventory_findings_never_change_verdict() -> None:
    inv = "indicator_inventory"
    assert verdict([(inv, "CRITICAL"), (inv, "HIGH"), (inv, "MEDIUM")]) == "no_rule_matched"
    assert verdict([(inv, "CRITICAL"), (P, "LOW")]) == "no_rule_matched"
    assert verdict([(inv, "LOW"), (P, "LOW")]) == "no_rule_matched"


def test_did_not_check_vocabulary_per_input_type() -> None:
    base = (
        "Whether the page or link is live",
        "The sender's or site's reputation",
        "Threat-feed listings",
        "The contents of attachments and documents",
        "Anything inside code repositories",
    )
    extra = "Phishing in this input type is not analysed yet"
    for t in InputType:
        if t is InputType.REPOSITORY:
            continue  # its own list, below
        expected = base + ((extra,) if t is InputType.NETWORK_CAPTURE else ())
        assert did_not_check(t.value) == expected


def test_only_the_negated_sentence_may_contain_safe() -> None:
    assert "safe" not in NO_RULE_MATCHED.replace("cannot prove something is safe", "").lower()
    for t in InputType:
        assert not any("safe" in line.lower() for line in did_not_check(t.value))


def test_did_not_check_mentions_skipped_parts_only_when_flagged() -> None:
    line = "Parts of this input that were past a size or nesting limit"
    assert line not in did_not_check("email")
    assert did_not_check("email", skipped=True)[-1] == line
    assert "safe" not in line.lower()


C = "codebase"


@pytest.mark.parametrize(
    ("findings", "expected"),
    [
        ([], "no_rule_matched"),
        ([(C, "INFO"), (C, "INFO")], "no_rule_matched"),
        ([(C, "LOW")], "review"),  # any listed finding: never "No rule matched" beside it
        ([(C, "LOW"), (C, "LOW")], "review"),
        ([(C, "MEDIUM")], "review"),
        ([(C, "HIGH")], "findings"),
        ([(C, "CRITICAL"), (C, "LOW")], "findings"),
        ([("indicator_inventory", "CRITICAL")], "no_rule_matched"),
    ],
)
def test_repository_verdict_uses_code_values(
    findings: list[tuple[str, str]], expected: str
) -> None:
    assert verdict(findings, "repository") == expected


def test_one_low_finding_is_not_enough_for_email() -> None:
    assert verdict([(P, "LOW")], "email") == "no_rule_matched"
    assert verdict([(P, "LOW"), (P, "LOW")], "email") == "suspicious"


def test_verdict_defaults_to_email_wording() -> None:
    assert verdict([(P, "HIGH")]) == verdict([(P, "HIGH")], "email") == "dangerous"
    for t in ("url", "page", "network_capture"):
        assert verdict([(P, "MEDIUM")], t) == "suspicious"


def test_repository_did_not_check_lists_code_items_not_phishing() -> None:
    lines = did_not_check("repository")
    assert lines == (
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
        "Files in UTF-16 or other encodings with zero bytes (read as binary, never scanned)",
        "Passwords written inside web addresses (https://user:password@host)",
        "Web addresses in comments, after the start of a string, built from parts or read "
        "from settings, and whether an address is reachable",
        "Whether the files are malware (any zip holding a source file is checked as code)",
        "Code security rules for languages other than Python, JavaScript, TypeScript, Java, C, "
        "C++, Go, PHP, Ruby and Rust",
        "Code in .tsx, .vue, .svelte, .phtml and ERB (.erb) files and in scripts inside HTML files",
        "Values followed across lines, functions or files",
        "Renamed or indirect calls (such as Ruby's send), star, relative, Java static and Go "
        "dot imports, PHP use function lines, Ruby include lines and Rust use aliases",
        "C and C++ macros (not expanded), Rust macro output and code inside Rust macro calls, "
        "and calls through function pointers",
        "Cookie, cross-origin, TLS, token and listen settings left at a library's default or "
        "set outside the code (only values written out in the call, object or annotation are "
        "read)",
        "Random numbers used as secrets in C, C++, Ruby and Rust, SQL built from strings in C "
        "and C++, deserialising of untrusted data in JavaScript, TypeScript, Go, C and C++ and "
        "with YAML.load on Ruby before 3.1, and JSON Web Token checks in PHP (no rule for these "
        "yet)",
    )
    assert not any("Phishing" in line or "Threat-feed" in line for line in lines)
    skipped = did_not_check("repository", skipped=True)
    assert skipped == (*lines, "Parts of this input that were past a size or nesting limit")


def test_no_safe_word_in_any_code_vocabulary() -> None:
    from tervon.engines.codebase.rules import RULES

    texts = [*did_not_check("repository", skipped=True), "findings", "review", NOTHING_ANALYSED]
    for rule in RULES.values():
        texts += [rule.plain, rule.explanation, rule.remediation, rule.category]
    for text in texts:  # \b: "unsafe" in a rule's name of a weakness is allowed
        assert not re.search(r"\bsafe\b", text, re.IGNORECASE), text


def test_code_truncated_counts_as_skipped() -> None:
    assert "code.truncated" in SKIP_RULES


@pytest.mark.parametrize(
    ("findings", "expected"),
    [
        ([], "nothing_analysed"),
        ([(C, "INFO"), ("indicator_inventory", "INFO")], "nothing_analysed"),
        ([(C, "LOW")], "review"),  # e.g. a secret in a text file: it is listed, not hidden
        ([(C, "HIGH")], "findings"),
    ],
)
def test_repository_with_nothing_analysed(findings: list[tuple[str, str]], expected: str) -> None:
    assert verdict(findings, "repository", nothing_analysed=True) == expected


def test_nothing_analysed_is_repository_only_and_matches_the_rules_table() -> None:
    from tervon.engines.codebase.rules import RULES

    assert verdict([], "email", nothing_analysed=True) == "no_rule_matched"
    assert RULES[NOTHING_ANALYSED_RULE].plain == NOTHING_ANALYSED
    assert "No rule matched" not in NOTHING_ANALYSED
