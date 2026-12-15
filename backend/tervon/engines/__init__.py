"""Detection engines. Importing this package registers the built-in engines."""

from tervon.engines.indicator_inventory import IndicatorInventoryEngine
from tervon.engines.registry import _ENGINES, register


def register_builtin_engines() -> None:
    """Safe to call repeatedly; only registers what is missing."""
    for engine in (IndicatorInventoryEngine(),):
        if engine.name not in _ENGINES:
            register(engine)


register_builtin_engines()
