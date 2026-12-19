"""Codebase engine: reads an uploaded repository zip and parses its source (never runs it).

Runs in the isolated child, which has no settings, so the archive limits are constants equal to
the Settings defaults (the API already checked the zip with those). Files are walked in sorted
order and parsed one at a time; each tree is dropped before the next file. Every limit hit is
counted in a `code.truncated` finding. Finding text here is fixed; it carries counts and fixed
kind names only, never names or content from the input.
"""

from collections import Counter
from collections.abc import Mapping, Sequence

from tervon.engines.base import AnalysisInput, EngineResult, FindingData, Severity
from tervon.engines.codebase.budget import Budget, SkipReason
from tervon.engines.codebase.files import FileKind, classify
from tervon.engines.codebase.parsers import parse_bounded
from tervon.intake.archives import UnsafeArchive, UploadTooLarge, read_zip_safely
from tervon.intake.types import InputType

MAX_ARCHIVE_FILES = 1000  # = Settings.max_archive_files default
MAX_ARCHIVE_BYTES = 50_000_000  # = Settings.max_archive_uncompressed_bytes default
DEADLINE_S = 20.0  # the child is killed at 30 s (Settings.analysis_timeout_seconds)
_BINARY_SNIFF = 8192
FILE_SECONDS = 3.0  # one file's parse; a file past it is skipped as parse_limit
_SOURCE = {k for k in FileKind if k.language}  # manifests are inventoried only (Task 10 parses)
_SKIPPED_KINDS = {FileKind.VENDOR: SkipReason.VENDOR, FileKind.MINIFIED: SkipReason.MINIFIED}
_RANK = {severity: rank for rank, severity in enumerate(Severity)}  # INFO lowest
_REMEDIATION = "No action needed; this is a summary of what TERVON read."


class RepositoryUnreadable(Exception):
    """Fixed message: never the archive's error text, which can quote a member name."""

    def __init__(self) -> None:
        super().__init__("repository could not be read")


class CodebaseEngine:
    name = "codebase"
    version = "0.1.0"
    input_types = frozenset({InputType.REPOSITORY})

    def __init__(
        self,
        deadline_s: float = DEADLINE_S,
        max_file_bytes: int = 1_000_000,
        max_findings: int = 300,
    ) -> None:
        self._limits = (deadline_s, max_file_bytes, max_findings)

    def analyze(self, item: AnalysisInput) -> EngineResult:
        budget = Budget(*self._limits)
        try:
            files = read_zip_safely(item.data, MAX_ARCHIVE_FILES, MAX_ARCHIVE_BYTES)
        except (UnsafeArchive, UploadTooLarge):
            raise RepositoryUnreadable() from None  # defence in depth: the API checked it too
        files = _strip_top_folder(files)
        counts: Counter[FileKind] = Counter()
        analysed = 0
        for path in sorted(files):
            data = files.pop(path)  # free each member once read
            kind = classify(path, len(data))
            if (kind in _SOURCE or kind is FileKind.MANIFEST) and b"\x00" in data[:_BINARY_SNIFF]:
                kind = FileKind.BINARY
            counts[kind] += 1
            if kind in _SKIPPED_KINDS:
                budget.skip(_SKIPPED_KINDS[kind])
            if kind.language is None:
                continue
            if budget.expired():
                budget.skip(SkipReason.DEADLINE)
            elif len(data) > budget.max_file_bytes:
                budget.skip(SkipReason.FILE_TOO_LARGE)
            elif (tree := parse_bounded(kind.language, data, FILE_SECONDS, budget.expired)) is None:
                budget.skip(SkipReason.DEADLINE if budget.expired() else SkipReason.PARSE_LIMIT)
            else:
                analysed += 1
                if tree.root_node.has_error:
                    budget.skip(SkipReason.PARSE_ERROR)  # an ERROR tree is never treated as clean
                del tree  # one tree at a time
        return EngineResult(findings=tuple(report([], budget, counts, analysed)), indicators=())


def _strip_top_folder(files: dict[str, bytes]) -> dict[str, bytes]:
    """GitHub-style zips put everything under one folder; drop it so paths start at the repo."""
    tops = {path.replace("\\", "/").split("/", 1)[0] for path in files}
    if len(tops) != 1 or any(len(path) <= len(next(iter(tops))) + 1 for path in files):
        return files
    cut = len(tops.pop()) + 1
    return {path[cut:]: data for path, data in files.items()}


def report(
    hits: Sequence[FindingData],
    budget: Budget,
    counts: Mapping[FileKind, int],
    analysed: int,
) -> list[FindingData]:
    """The `max_findings` most serious hits, then the summaries. The summaries are added after
    the cap so the skip counts (including the cap itself) can never be cut."""
    ranked = sorted(hits, key=lambda f: -_RANK[f.severity])  # stable: first seen wins a tie
    if len(ranked) > budget.max_findings:
        budget.skip(SkipReason.FINDING_CAP, len(ranked) - budget.max_findings)
    out = ranked[: budget.max_findings]
    inventory = ", ".join(f"{kind} {counts[kind]}" for kind in FileKind if counts.get(kind))
    out.append(
        _summary(
            "code.inventory",
            inventory or "No files",
            "Files TERVON found in the repository, counted by kind.",
            "TERVON counted the files in this repository by kind.",
        )
    )
    if not analysed:
        out.append(
            _summary(
                "code.nothing_analysed",
                "No source file was analysed",
                "The repository had no source file in a supported language that TERVON could "
                "read within its limits.",
                "Nothing in this repository was analysed, so TERVON can tell you nothing about it.",
            )
        )
    if budget.skipped:
        skipped = ", ".join(f"{reason} {n}" for reason, n in sorted(budget.skipped.items()))
        out.append(
            _summary(
                "code.truncated",
                f"Skipped: {skipped}",
                "Some files were skipped or only partly read: vendored, minified, past a size, "
                "time or parse limit, or findings past the limit were dropped. Counts are in "
                "the evidence.",
                "TERVON did not fully check some files: they were vendored, minified or past a "
                "size, time or parse limit.",
            )
        )
    return out


def _summary(rule_id: str, evidence: str, explanation: str, plain: str) -> FindingData:
    return FindingData(
        category="code",
        severity=Severity.INFO,
        evidence=evidence,
        explanation=explanation,
        remediation=_REMEDIATION,
        rule_id=rule_id,
        plain=plain,
    )
