"""Process-wide list of engines. Engines run in registration order."""

from tervon.engines.base import Engine
from tervon.intake.types import InputType
from tervon.limits import FINDING_LIMITS

_ENGINES: dict[str, Engine] = {}


def _check_text(engine: Engine, attr: str, limit: int) -> None:
    value = getattr(engine, attr, None)
    if not isinstance(value, str) or not 1 <= len(value) <= limit:
        raise ValueError(f"engine {attr} must be a string of 1 to {limit} characters")


def register(engine: Engine) -> None:
    _check_text(engine, "name", FINDING_LIMITS["engine"])
    _check_text(engine, "version", FINDING_LIMITS["engine_version"])
    types = getattr(engine, "input_types", None)
    if not isinstance(types, frozenset) or not all(isinstance(t, InputType) for t in types):
        raise TypeError(f"engine {engine.name!r}: input_types must be a frozenset of InputType")
    if not types:
        raise ValueError(f"engine {engine.name!r}: input_types must not be empty")
    if not callable(getattr(engine, "analyze", None)):
        raise TypeError(f"engine {engine.name!r}: analyze must be callable")
    if engine.name in _ENGINES:
        raise ValueError(f"an engine named {engine.name!r} is already registered")
    _ENGINES[engine.name] = engine


def is_registered(name: str) -> bool:
    return name in _ENGINES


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
