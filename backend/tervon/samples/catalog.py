"""The sample gallery: manifest plus bytes, loaded once and validated at load."""

import json
from dataclasses import dataclass
from pathlib import Path

from tervon.core.config import Settings
from tervon.intake.detect import detect_input_type
from tervon.intake.types import InputType

_DIR = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Sample:
    id: str
    title: str
    description: str
    input_type: str
    filename: str
    synthetic: bool
    data: bytes


_cache: dict[str, Sample] | None = None


def load_samples(max_bytes: int | None = None) -> dict[str, Sample]:
    """{id: Sample}. Raises ValueError if a file is missing or too big, or its declared type
    differs from what detection says. The only paths read come from the committed manifest."""
    global _cache
    if _cache is not None:
        return _cache
    limit = Settings().max_upload_bytes if max_bytes is None else max_bytes
    samples: dict[str, Sample] = {}
    for entry in json.loads((_DIR / "manifest.json").read_text(encoding="utf-8")):
        data = (_DIR / "data" / Path(entry["filename"]).name).read_bytes()
        sample = Sample(data=data, **entry)
        if len(data) > limit:
            raise ValueError(f"sample {sample.id} is over max_upload_bytes")
        if detect_input_type(sample.filename, data) != InputType(sample.input_type):
            raise ValueError(f"sample {sample.id} does not detect as {sample.input_type}")
        if not sample.synthetic or sample.id in samples:
            raise ValueError(f"sample {sample.id} is not synthetic or duplicated")
        samples[sample.id] = sample
    _cache = samples
    return samples
