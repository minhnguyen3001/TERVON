"""Process-wide list of engines. Engines run in registration order."""

from tervon.engines.base import Engine
from tervon.intake.types import InputType

_ENGINES: dict[str, Engine] = {}


def register(engine: Engine) -> None:
    if engine.name in _ENGINES:
        raise ValueError(f"an engine named {engine.name!r} is already registered")
    _ENGINES[engine.name] = engine


def engines_for(input_type: InputType) -> list[Engine]:
    return [e for e in _ENGINES.values() if input_type in e.input_types]


def get_engine(name: str) -> Engine:
    try:
        return _ENGINES[name]
    except KeyError:
        raise KeyError(f"no engine named {name!r} is registered") from None


def clear_registry() -> None:
    """Tests only."""
    _ENGINES.clear()
