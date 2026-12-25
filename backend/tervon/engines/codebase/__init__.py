"""Codebase engine: reads an uploaded repository zip and parses its source (never runs it).

Runs in the isolated child, which has no settings, so the archive limits are constants equal to
the Settings defaults (the API already checked the zip with those). Files are walked in sorted
order and parsed one at a time; each tree is dropped before the next file. Every limit hit is
counted in a `code.truncated` finding. Every text file (not binary, vendored or minified) is
scanned for secrets (secrets.py): a secret's evidence is its masked value. A parsed file in a
language with pattern rules (lang_python.py, lang_javascript.py, lang_java.py, lang_c.py,
lang_go.py, lang_php.py, lang_ruby.py, lang_rust.py) is scanned by them, also when its tree
has syntax errors; their evidence is the source line, cut and cleaned (patterns.py). Their
string literals are also checked for clear-text network addresses (literals.py), with the same
evidence. A .h file is read as C++ when a .cpp, .cc or .hpp file shares its folder
(files.cpp_folders), else as C.
Dependency manifests (manifests.py) give `package` indicators, the first MAX_PACKAGES
different ones in file order, and a `code.dependencies` finding with counts by ecosystem only.
With a MemberSelection (the runner's crash search) only the selected members of the sorted walk are
read; the excluded ones are counted as engine_crash and by kind in the inventory (from path
and size only), and the result carries the member count. Finding paths go through
display_path. Other finding text here is fixed and carries counts and fixed kind names only,
never names or content from the input.
"""

import json
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import partial
from pathlib import PurePosixPath

import tree_sitter

from tervon.engines.base import AnalysisInput, EngineResult, FindingData, MemberSelection, Severity
from tervon.engines.codebase.budget import Budget, SkipReason
from tervon.engines.codebase.files import FileKind, classify, cpp_folders, display_path
from tervon.engines.codebase.lang_c import scan as scan_c
from tervon.engines.codebase.lang_go import scan as scan_go
from tervon.engines.codebase.lang_java import scan as scan_java
from tervon.engines.codebase.lang_javascript import scan as scan_javascript
from tervon.engines.codebase.lang_php import scan as scan_php
from tervon.engines.codebase.lang_python import scan as scan_python
from tervon.engines.codebase.lang_ruby import scan as scan_ruby
from tervon.engines.codebase.lang_rust import scan as scan_rust
from tervon.engines.codebase.literals import scan_literals
from tervon.engines.codebase.manifests import (
    MAX_MANIFEST_BYTES,
    MAX_PACKAGE_REPLY_BYTES,
    MAX_PACKAGES,
    ManifestError,
    indicator_value,
    parse_manifest,
)
from tervon.engines.codebase.parsers import parse_bounded
from tervon.engines.codebase.rules import RULES
from tervon.engines.codebase.secrets import TEST_SUFFIX, RawHit, in_test_path, scan_secrets
from tervon.intake.archives import UnsafeArchive, UploadTooLarge, read_zip_safely
from tervon.intake.indicators import Indicator, IndicatorKind
from tervon.intake.types import InputType

MAX_ARCHIVE_FILES = 1000  # = Settings.max_archive_files default
MAX_ARCHIVE_BYTES = 50_000_000  # = Settings.max_archive_uncompressed_bytes default
# The child is killed at 30 s (Settings.analysis_timeout_seconds). Raised from 20 s (owner
# approval, 2026-12-24, at most 25 s) when the cross-language rules were added: the synthetic
# worst cases in the strict child (Linux arm64, test_engine.py) then took up to 22.6 s for 1000
# Python files naming every rule's trigger words, 24.1 s with 68 address strings per file
# added, and 20.5-20.6 s for the C/C++ and JavaScript/TypeScript ones.
DEADLINE_S = 25.0
_BINARY_SNIFF = 8192
FILE_SECONDS = 3.0  # one file's parse; a file past it is skipped as parse_limit
_SKIPPED_KINDS = {FileKind.VENDOR: SkipReason.VENDOR, FileKind.MINIFIED: SkipReason.MINIFIED}
_NOT_TEXT = {FileKind.BINARY, FileKind.VENDOR, FileKind.MINIFIED}  # every other file is scanned
_SCANNERS: dict[str, Callable[..., list[RawHit]]] = {  # pattern-rule scan of a parsed file
    "python": scan_python,
    "javascript": partial(scan_javascript, "javascript"),
    "typescript": partial(scan_javascript, "typescript"),
    "java": scan_java,
    "c": partial(scan_c, "c"),
    "cpp": partial(scan_c, "cpp"),
    "go": scan_go,
    "php": scan_php,
    "ruby": scan_ruby,
    "rust": scan_rust,
}
_ONCE_PER_FILE = (SkipReason.DEADLINE, SkipReason.TOO_DEEP)
# Lowered under test folders, like secrets (rules.py): there they are usually test data.
_TEST_TWINS = {"java.insecure_random", "php.insecure_random", "net.cleartext_url"}
_RANK = {severity: rank for rank, severity in enumerate(Severity)}  # INFO lowest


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
        cpp = cpp_folders(files)  # from every member, so a selection reads .h files the same way
        names = sorted(files)
        total = len(names)
        counts: Counter[FileKind] = Counter()
        if (selection := item.members) is not None:
            names, skipped = _select(names, selection, budget)
            for path in skipped:  # in the inventory too, by kind (path and size only)
                counts[_kind(path, files.pop(path), cpp)] += 1
        hits: list[FindingData] = []
        analysed = 0
        packages = _Packages()
        manifests_read = 0
        for path in names:
            data = files.pop(path)  # free each member once read
            kind = _kind(path, data, cpp)
            counts[kind] += 1
            if kind in _SKIPPED_KINDS:
                budget.skip(_SKIPPED_KINDS[kind])
            if kind in _NOT_TEXT or not data:
                continue
            if budget.expired():
                budget.skip(SkipReason.DEADLINE)
                continue
            if kind is FileKind.MANIFEST:  # before the size check below: its own limit and label
                manifests_read += _read_manifest(path, data, packages, budget)
            if len(data) > budget.max_file_bytes:
                budget.skip(SkipReason.FILE_TOO_LARGE)
                continue
            text = data.decode("utf-8", "replace")
            hits.extend(_finding(path, h) for h in scan_secrets(path, text, budget))
            del text
            if kind.language is None:
                continue
            if (tree := parse_bounded(kind.language, data, FILE_SECONDS, budget.expired)) is None:
                budget.skip(SkipReason.DEADLINE if budget.expired() else SkipReason.PARSE_LIMIT)
            else:
                analysed += 1
                if tree.root_node.has_error:
                    budget.skip(SkipReason.PARSE_ERROR)  # an ERROR tree is never treated as clean
                hits.extend(
                    _finding(path, h) for h in _scan(path, kind.language, tree, data, budget)
                )
                del tree  # one tree at a time
        deps = _dependencies(manifests_read, packages.listed)
        findings = report(hits, budget, counts, analysed, deps)
        return EngineResult(
            findings=tuple(findings),
            indicators=tuple(Indicator(IndicatorKind.PACKAGE, v) for v in packages.listed),
            members=None if selection is None else total,
        )


@dataclass
class _Packages:
    listed: dict[str, str] = field(default_factory=dict)  # indicator value to ecosystem, in order
    reply_bytes: int = 0  # the listed values' size in the child's JSON reply


def _read_manifest(path: str, data: bytes, packages: _Packages, budget: Budget) -> int:
    """Adds the manifest's new packages to `packages.listed`. Entries past
    MAX_PACKAGES are counted as package_cap; a new package that would take the values past
    MAX_PACKAGE_REPLY_BYTES is counted as package_bytes and not listed. Returns 1 when the
    manifest was read, 0 when it was skipped (counted)."""
    if len(data) > MAX_MANIFEST_BYTES:
        budget.skip(SkipReason.MANIFEST_TOO_LARGE)
        return 0
    try:
        found = parse_manifest(path, data.decode("utf-8-sig", "replace"))  # a BOM is not a name
    except ManifestError:
        budget.skip(SkipReason.MANIFEST_ERROR)
        return 0
    for package in found:
        value = indicator_value(package)
        if value in packages.listed:
            continue
        if len(packages.listed) >= MAX_PACKAGES:
            budget.skip(SkipReason.PACKAGE_CAP)  # every entry: remembering them would be unbounded
            continue
        size = len(json.dumps(value)) + 16  # as the reply writes it, with ["package", ...],
        if packages.reply_bytes + size > MAX_PACKAGE_REPLY_BYTES:
            budget.skip(SkipReason.PACKAGE_BYTES)  # a shorter one later may still fit
            continue
        packages.listed[value] = package.ecosystem
        packages.reply_bytes += size
    return 1


def _dependencies(manifests_read: int, packages: Mapping[str, str]) -> str | None:
    """`code.dependencies` evidence: counts only (ecosystem names are ours, never the input's)."""
    if not manifests_read:
        return None
    by_ecosystem = Counter(packages.values())
    listed = ", ".join(f"{e} {by_ecosystem[e]}" for e in sorted(by_ecosystem)) or "0"
    return f"Manifests read {manifests_read}; packages listed: {listed}"


def _kind(path: str, data: bytes, cpp: frozenset[PurePosixPath]) -> FileKind:
    kind = classify(path, len(data), cpp)
    if kind not in _NOT_TEXT and b"\x00" in data[:_BINARY_SNIFF]:
        return FileKind.BINARY
    return kind


def _select(
    names: list[str], selection: MemberSelection, budget: Budget
) -> tuple[list[str], list[str]]:
    """The members [lo, hi) of the sorted walk minus the excluded ones, and the excluded ones
    in that range, counted as engine_crash (files that made the analyser stop in an earlier
    run; they are skipped, never read)."""
    end = min(selection.hi, len(names))
    excluded = {i for i in selection.exclude if selection.lo <= i < end}
    if excluded:
        budget.skip(SkipReason.ENGINE_CRASH, len(excluded))
    kept = [names[i] for i in range(selection.lo, end) if i not in excluded]
    return kept, [names[i] for i in sorted(excluded)]


def _scan(
    path: str, language: str, tree: tree_sitter.Tree, data: bytes, budget: Budget
) -> list[RawHit]:
    """The language's pattern rules, then the string-literal rules. A file both scans stop on
    (deadline, too_deep) is counted once: those reasons count files."""
    before = {reason: budget.skipped[reason] for reason in _ONCE_PER_FILE}
    scanner = _SCANNERS.get(language)
    found = scanner(tree, data, budget) if scanner else []
    found += scan_literals(language, tree, data, budget)
    for reason, count in before.items():
        if budget.skipped[reason] > count + 1:  # never set a zero entry: it would be listed
            budget.skipped[reason] = count + 1
    if in_test_path(path):
        found = [_test_twin(h) for h in found]
    return found


def _test_twin(hit: RawHit) -> RawHit:
    if hit.rule_id not in _TEST_TWINS:
        return hit
    return hit._replace(rule_id=hit.rule_id + TEST_SUFFIX)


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
    dependencies: str | None = None,
) -> list[FindingData]:
    """The `max_findings` most serious hits, then the summaries. The summaries are added after
    the cap so the skip counts (including the cap itself) can never be cut. `dependencies` is
    the `code.dependencies` evidence, None when no manifest was read."""
    ranked = sorted(hits, key=lambda f: -_RANK[f.severity])  # stable: first seen wins a tie
    if len(ranked) > budget.max_findings:
        budget.skip(SkipReason.FINDING_CAP, len(ranked) - budget.max_findings)
    out = ranked[: budget.max_findings]
    inventory = ", ".join(f"{kind} {counts[kind]}" for kind in FileKind if counts.get(kind))
    out.append(_summary("code.inventory", inventory or "No files"))
    if dependencies is not None:
        out.append(_summary("code.dependencies", dependencies))
    if not analysed:
        out.append(_summary("code.nothing_analysed", "No source file was analysed"))
    if budget.skipped:
        skipped = ", ".join(f"{reason} {n}" for reason, n in sorted(budget.skipped.items()))
        out.append(_summary("code.truncated", f"Skipped: {skipped}"))
    return out


def _finding(path: str, hit: RawHit) -> FindingData:
    rule = RULES[hit.rule_id]
    return FindingData(
        category=rule.category,
        severity=rule.severity,
        evidence=hit.snippet,
        explanation=rule.explanation,
        remediation=rule.remediation,
        cwe=rule.cwe,
        file_path=display_path(path),
        line_start=hit.line,
        line_end=hit.line,
        rule_id=hit.rule_id,
        plain=rule.plain,
    )


def _summary(rule_id: str, evidence: str) -> FindingData:
    rule = RULES[rule_id]
    return FindingData(
        category=rule.category,
        severity=rule.severity,
        evidence=evidence,
        explanation=rule.explanation,
        remediation=rule.remediation,
        rule_id=rule_id,
        plain=rule.plain,
    )
