"""Test-only engines that run the tree-sitter parsers inside the isolated child. The child imports
this module by name (`tests.engines.codebase.parser_engines`), so it must not import pytest or
the database layer."""

import json
import os
import resource
import sys
import time

from tervon.engines import registry
from tervon.engines.base import AnalysisInput, EngineResult, FindingData, Severity
from tervon.engines.codebase import CodebaseEngine
from tervon.engines.codebase.parsers import LANGUAGES, get_parser, parse, parse_bounded
from tervon.intake.types import InputType
from tests.engines.codebase.sources import (
    HELLO,
    REALISTIC_SIZES,
    UNITS,
    max_depth,
    nested,
    realistic,
)


def _peak_rss_bytes() -> int:
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak if sys.platform == "darwin" else peak * 1024  # Linux reports KiB


def _resident_bytes() -> int | None:
    if not os.path.exists("/proc/self/statm"):
        return None
    with open("/proc/self/statm", "rb") as f:
        return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")


def _result(evidence: str) -> EngineResult:
    finding = FindingData(
        category="test", severity=Severity.INFO, evidence=evidence, explanation="x", remediation="r"
    )
    return EngineResult(findings=(finding,), indicators=())


class _Base:
    version = "1.0"
    input_types = frozenset(InputType)
    name = ""


class ParseAll(_Base):
    """Parses a hello world and the deeply nested inputs in every language; reports root types,
    end bytes and the deepest node."""

    name = "t_parse_all"

    def analyze(self, item: AnalysisInput) -> EngineResult:
        out = {}
        for language in LANGUAGES:
            hello = parse(language, HELLO[language]).root_node
            roots = [parse(language, src).root_node for src in nested(language)]
            depth = max(max_depth(root) for root in roots)
            out[language] = [hello.type, hello.has_error, [r.end_byte for r in roots], depth]
        return _result(json.dumps(out))


class ParseBig(_Base):
    """Parses the input as JavaScript; reports seconds and peak RSS of this child."""

    name = "t_parse_big"

    def analyze(self, item: AnalysisInput) -> EngineResult:
        parse("javascript", b"1;")  # load the grammar first, so only the big parse is timed
        before = _peak_rss_bytes()
        t0 = time.perf_counter()
        tree = parse("javascript", item.data)
        seconds = time.perf_counter() - t0
        stats = {
            "seconds": seconds,
            "rss_before": before,
            "rss_peak": _peak_rss_bytes(),
            "root": tree.root_node.type,
            "end_byte": tree.root_node.end_byte,
        }
        return _result(json.dumps(stats))


class ParseRealistic(_Base):
    """Creates every parser, then parses the synthetic realistic files of each new language
    through parse_bounded (twice each); reports microseconds per byte, Nones and the resident
    size (ru_maxrss is no use here: Linux carries the parent's peak across fork and exec)."""

    name = "t_parse_realistic"

    def analyze(self, item: AnalysisInput) -> EngineResult:
        for language in LANGUAGES:
            get_parser(language)
        out: dict[str, object] = {"rss_loaded": _resident_bytes()}
        for language in UNITS:
            us, nones, errors, total = [], 0, 0, 0
            for size in REALISTIC_SIZES:
                source = realistic(language, size)
                best = float("inf")
                for _ in range(2):  # the faster of two, so a pause of this process is not counted
                    t1 = time.perf_counter()
                    tree = parse_bounded(language, source, 20.0, lambda: False)
                    best = min(best, time.perf_counter() - t1)
                    nones += tree is None
                    errors += tree is not None and tree.root_node.has_error
                us.append(best / len(source) * 1e6)
                total += len(source)
            out[language] = {"us": us, "nones": nones, "errors": errors, "bytes": total}
        out["rss_end"] = _resident_bytes()
        return _result(json.dumps(out))


class CodebaseMeasured(_Base):
    """Runs the real codebase engine; reports its seconds, this child's peak RSS, the
    findings (rule id to evidence) and the number of indicators."""

    name = "t_codebase_measured"

    def analyze(self, item: AnalysisInput) -> EngineResult:
        t0 = time.perf_counter()
        result = CodebaseEngine().analyze(item)
        stats = {
            "seconds": time.perf_counter() - t0,
            "rss_peak": _peak_rss_bytes(),
            "findings": {f.rule_id: f.evidence for f in result.findings},
            "indicators": len(result.indicators),
        }
        return _result(json.dumps(stats))


for _engine in (ParseAll(), ParseBig(), ParseRealistic(), CodebaseMeasured()):
    if not registry.is_registered(_engine.name):
        registry.register(_engine)
