"""The verdict shown for a finished analysis, and what TERVON did not check.

Never says "safe" except in the negated NO_RULE_MATCHED sentence. Fixed vocabulary only.
"""

from collections.abc import Sequence
from typing import Literal

from tervon.intake.types import InputType

# Repositories get code wording ("findings", "review", "nothing_analysed"), not phishing wording.
Verdict = Literal[
    "dangerous", "suspicious", "findings", "review", "no_rule_matched", "nothing_analysed"
]

NO_RULE_MATCHED = "No rule matched. TERVON cannot prove something is safe."
# The engine's code.nothing_analysed summary: no file in a language with a parser was parsed.
NOTHING_ANALYSED_RULE = "code.nothing_analysed"
# = RULES["code.nothing_analysed"].plain (tests keep them equal; the API does not import engines).
NOTHING_ANALYSED = (
    "No source file in a supported language was analysed, so TERVON can tell you little about "
    "this code."
)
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
    "Files in UTF-16 or other encodings with zero bytes (read as binary, never scanned)",
    "Passwords written inside web addresses (https://user:password@host)",
    "Web addresses in comments, after the start of a string, built from parts or read from "
    "settings, and whether an address is reachable",
    "Whether the files are malware (any zip holding a source file is checked as code)",
    "Code security rules for languages other than Python, JavaScript, TypeScript, Java, C, C++, "
    "Go, PHP, Ruby and Rust",
    "Code in .tsx, .vue, .svelte, .phtml and ERB (.erb) files and in scripts inside HTML files",
    "Values followed across lines, functions or files",
    "Renamed or indirect calls (such as Ruby's send), star, relative, Java static and Go dot "
    "imports, PHP use function lines, Ruby include lines and Rust use aliases",
    "C and C++ macros (not expanded), Rust macro output and code inside Rust macro calls, and "
    "calls through function pointers",
    "Cookie, cross-origin, TLS, token and listen settings left at a library's default or set "
    "outside the code (only values written out in the call, object or annotation are read)",
    "Random numbers used as secrets in C, C++, Ruby and Rust, SQL built from strings in C and "
    "C++, "
    "deserialising of untrusted data in JavaScript, TypeScript, Go, C and C++ and with YAML.load "
    "on Ruby before 3.1, and JSON Web Token checks in PHP (no rule for these yet)",
)
SKIPPED = "Parts of this input that were past a size or nesting limit"
SKIP_RULES = ("email.truncated", "engine.truncated", "code.truncated")
_NOT_ANALYSED = "Phishing in this input type is not analysed yet"
_NOT_ANALYSED_TYPES = (InputType.NETWORK_CAPTURE,)


def verdict(
    findings: Sequence[tuple[str, str]], input_type: str = "email", nothing_analysed: bool = False
) -> Verdict:
    """From (engine, severity) pairs. The indicator inventory only lists, it never judges.

    `nothing_analysed`: the repository has a code.nothing_analysed finding, that is, no file in
    a language TERVON parses (Python, JavaScript, TypeScript, Java, C, C++, Go, PHP, Ruby,
    Rust) was parsed.
    Secrets are scanned in every text file and manifests are read either way, so a secret or
    any other finding above INFO still gives "findings" or "review"; only a result that would
    otherwise be "no_rule_matched" becomes "nothing_analysed", never "No rule matched" alone.
    """
    code = input_type == InputType.REPOSITORY
    severities = [s for engine, s in findings if engine != "indicator_inventory"]
    if any(s in ("HIGH", "CRITICAL") for s in severities):
        return "findings" if code else "dangerous"
    if code and "LOW" in severities:  # a listed code finding never sits beside "No rule matched"
        return "review"
    if "MEDIUM" in severities or severities.count("LOW") >= 2:
        return "review" if code else "suspicious"
    return "nothing_analysed" if code and nothing_analysed else "no_rule_matched"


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
