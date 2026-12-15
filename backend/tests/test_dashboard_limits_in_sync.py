"""The dashboard copies two backend defaults into a constants file; fail if they drift."""

import re
from pathlib import Path

import pytest

from tervon.core.config import Settings

LIMITS_TS = Path(__file__).resolve().parents[2] / "apps/dashboard/src/lib/limits.ts"


def _ts_constant(source: str, name: str) -> int:
    match = re.search(rf"export const {name} = ([\d_]+);", source)
    assert match, f"{name} not found in {LIMITS_TS}: was it renamed or moved?"
    return int(match.group(1).replace("_", ""))


def test_dashboard_limits_match_settings_defaults() -> None:
    if not LIMITS_TS.parent.parent.parent.exists():
        pytest.skip("no apps/dashboard in this checkout")
    assert LIMITS_TS.exists(), f"{LIMITS_TS} is missing: update this test if the constants moved"
    source = LIMITS_TS.read_text()
    fields = Settings.model_fields
    assert _ts_constant(source, "MAX_UPLOAD_BYTES") == fields["max_upload_bytes"].default
    assert _ts_constant(source, "HOURLY_ANALYSIS_LIMIT") == fields["hourly_analysis_limit"].default
