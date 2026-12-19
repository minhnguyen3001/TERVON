"""Limits for one codebase analysis. Every limit hit is counted under a fixed reason, never
silently dropped."""

import time
from collections import Counter


class Budget:
    def __init__(
        self, deadline_s: float, max_file_bytes: int = 1_000_000, max_findings: int = 300
    ) -> None:
        """`deadline_s` is the seconds allowed from now."""
        self._deadline = time.monotonic() + deadline_s
        self.max_file_bytes = max_file_bytes
        self.max_findings = max_findings
        self.skipped: Counter[str] = Counter()

    def expired(self) -> bool:
        return time.monotonic() >= self._deadline

    def skip(self, reason: str, count: int = 1) -> None:
        self.skipped[reason] += count
