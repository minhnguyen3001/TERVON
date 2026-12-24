"""Limits for one codebase analysis. Every limit hit is counted under a fixed reason, never
silently dropped."""

import time
from collections import Counter
from enum import StrEnum


class SkipReason(StrEnum):
    DEADLINE = "deadline"
    ENGINE_CRASH = "engine_crash"
    FILE_TOO_LARGE = "file_too_large"
    FINDING_CAP = "finding_cap"
    IMPORT_CAP = "import_cap"
    LONG_LINE = "long_line"
    MANIFEST_ERROR = "manifest_error"
    MANIFEST_TOO_LARGE = "manifest_too_large"
    MINIFIED = "minified"
    PACKAGE_BYTES = "package_bytes"
    PACKAGE_CAP = "package_cap"
    PARSE_ERROR = "parse_error"
    PARSE_LIMIT = "parse_limit"
    RULE_CAP = "rule_cap"
    SECRET_CAP = "secret_cap"
    TOO_DEEP = "too_deep"
    VENDOR = "vendor"


class Budget:
    def __init__(
        self, deadline_s: float, max_file_bytes: int = 1_000_000, max_findings: int = 300
    ) -> None:
        """`deadline_s` is the seconds allowed from now."""
        self._deadline = time.monotonic() + deadline_s
        self.max_file_bytes = max_file_bytes
        self.max_findings = max_findings
        self.skipped: Counter[SkipReason] = Counter()

    def expired(self) -> bool:
        return time.monotonic() >= self._deadline

    def skip(self, reason: SkipReason, count: int = 1) -> None:
        self.skipped[SkipReason(reason)] += count  # an unknown reason raises ValueError
