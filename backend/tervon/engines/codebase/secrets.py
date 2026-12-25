"""Hard-coded secrets in any text file. Never logs or returns a secret: a hit's snippet is the
masked value (or fixed text), at most about 30 characters.

Every pattern is precompiled and linear in practice: each typed one starts with a literal (so
the regex engine can search for it fast) followed by a lookbehind on the character before it,
so a run of token characters is tried from one start only; repeats are bounded and
possessive, so nothing is retried; no pattern crosses a newline. Lines past MAX_LINE characters
are scanned up to MAX_LINE only and counted as `long_line`. The regex scan of a file is always
complete; what is bounded is the Python work on its matches: per pattern per file, at most
MAX_HITS kept hits and MAX_EXAMINED matches examined. Matches never examined once either bound
is reached are counted as `secret_cap`.

Measured on the synthetic corpus (scripts/eval_codebase.py): a private-key header line alone counts,
also in code that only checks whether a text starts with that header; the generic
rule flags any non-placeholder value of 12 or more characters with enough entropy under a
secret-like name, also one that is not a secret (`PASSWORD_RESET_URL = "/account/password/..."`),
and misses an assignment with a type annotation (`password: str = "..."`).
"""

import bisect
import math
import re
from collections import Counter
from itertools import accumulate
from typing import NamedTuple

from tervon.engines.codebase.budget import Budget, SkipReason

MAX_LINE = 10_000
MAX_HITS = 50  # kept hits per pattern per file
MAX_EXAMINED = 1000  # matches examined per pattern per file, kept or rejected
_TEST_DIRS = {"test", "tests", "spec", "specs", "fixtures", "examples", "docs"}
TEST_SUFFIX = ".test_path"  # rules.py holds the lowered twin of every rule given it


class RawHit(NamedTuple):
    rule_id: str
    line: int
    snippet: str


_B64 = "A-Za-z0-9_-"
_TYPED = (  # (rule id, pattern); a rule may have more than one pattern
    (
        "secret.private_key",
        re.compile(
            r"-----BEGIN (?:(?:RSA|DSA|EC|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY(?: BLOCK)?-----"
        ),
    ),
    ("secret.aws_access_key", re.compile(r"A[KS]IA(?<![A-Z0-9]....)[A-Z0-9]{16}(?![A-Z0-9])")),
    (
        "secret.github_token",
        re.compile(r"gh[po]_(?<![A-Za-z0-9_]....)[A-Za-z0-9]{36}(?![A-Za-z0-9])"),
    ),
    (
        "secret.github_token",
        re.compile(r"github_pat_(?<![A-Za-z0-9_]github_pat_)[A-Za-z0-9_]{36,255}+"),
    ),
    ("secret.slack_token", re.compile(r"xox[abprs]-(?<![A-Za-z0-9-].....)[A-Za-z0-9-]{10,250}+")),
    ("secret.stripe_key", re.compile(r"sk_live_(?<![A-Za-z0-9_]sk_live_)[A-Za-z0-9]{24,247}+")),
    (
        "secret.google_api_key",
        re.compile(rf"AIza(?<![{_B64}]AIza)[{_B64}]{{35}}(?![{_B64}])"),
    ),
    (
        "secret.jwt",
        re.compile(
            rf"eyJ(?<![{_B64}]eyJ)[{_B64}]{{10,4096}}+\.eyJ[{_B64}]{{10,4096}}+\.[{_B64}]{{10,4096}}+"
        ),
    ),
)
_GENERIC_ID = "secret.generic_assignment"
_GENERIC = re.compile(
    r"(?i)(?:secret|passwd|password|token|api[_-]?key)[\w.-]{0,40}+[\"']?[ \t]{0,5}+"
    r"(?::=|=>|=(?!=)|:)[ \t]{0,5}+([\"'])([^\"'\r\n]{12,200}+)\1"
)
_PLACEHOLDERS = "changeme example xxxx placeholder dummy redacted your_ your- < ${ {{ ****".split()
_FROM_ENV = ("os.environ", "getenv", "process.env")
_PRIVATE_KEY_SNIPPET = "private key block (not shown)"


def mask(value: str) -> str:
    """The first 4 characters (fewer for a value under 8, so it never shows in full) plus the
    length. A shown character that is not printable ASCII becomes `?`."""
    shown = "".join(
        c if c.isascii() and c.isprintable() else "?" for c in value[: min(4, len(value) // 2)]
    )
    return f"{shown}... ({len(value)} chars)"


def _placeholder(value: str, line: str) -> bool:
    """An obvious placeholder, a value read from the environment, or too little entropy."""
    lowered = value.lower()
    if any(p in lowered for p in _PLACEHOLDERS) or any(e in line for e in _FROM_ENV):
        return True
    n = len(value)
    return -sum(k / n * math.log2(k / n) for k in Counter(value).values()) < 3.0


def scan_secrets(path: str, text: str, budget: Budget | None = None) -> list[RawHit]:
    """Hits in `text` (the file at in-zip `path`), in line order. In a test path (in_test_path)
    each rule id gets the `.test_path` suffix (its lowered twin)."""
    lines = text.split("\n")
    long = [i for i, line in enumerate(lines) if len(line) > MAX_LINE]
    if long:
        for i in long:
            lines[i] = lines[i][:MAX_LINE]
        text = "\n".join(lines)
        if budget is not None:
            budget.skip(SkipReason.LONG_LINE, len(long))
    starts = list(accumulate((len(line) + 1 for line in lines[:-1]), initial=0))
    found: list[tuple[int, int, str, str]] = []  # (line, offset, rule, snippet)
    typed_lines: set[int] = set()  # a line a typed rule matched is not reported again as generic
    for rule_id, pattern in (*_TYPED, (_GENERIC_ID, _GENERIC)):
        matches = pattern.finditer(text)
        kept = 0
        for examined, m in enumerate(matches):
            if kept == MAX_HITS or examined == MAX_EXAMINED:
                if budget is not None:
                    budget.skip(SkipReason.SECRET_CAP, 1 + sum(1 for _ in matches))
                break
            line = bisect.bisect_right(starts, m.start())
            if rule_id != _GENERIC_ID:
                typed_lines.add(line)
                snippet = _PRIVATE_KEY_SNIPPET if rule_id == "secret.private_key" else mask(m[0])
            elif line in typed_lines or _placeholder(m[2], lines[line - 1]):
                continue
            else:
                snippet = mask(m[2])
            found.append((line, m.start(), rule_id, snippet))
            kept += 1
    suffix = TEST_SUFFIX if in_test_path(path) else ""
    return [RawHit(rule + suffix, line, snip) for line, _, rule, snip in sorted(found)]


def in_test_path(path: str) -> bool:
    """Whether the file is under a test, spec, fixture, example or docs folder, or is a Ruby
    test file (`*_spec.rb`, `*_test.rb`, `test_*.rb`)."""
    parts = path.replace("\\", "/").lower().split("/")
    name = parts[-1]
    ruby_test = name.endswith(("_spec.rb", "_test.rb")) or (
        name.startswith("test_") and name.endswith(".rb")
    )
    return ruby_test or bool(_TEST_DIRS.intersection(parts[:-1]))
