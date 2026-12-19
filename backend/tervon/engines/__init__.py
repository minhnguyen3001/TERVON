"""Detection engines. Importing this package registers the built-in engines."""

from tervon.engines.codebase import CodebaseEngine
from tervon.engines.indicator_inventory import IndicatorInventoryEngine
from tervon.engines.phishing import PhishingEngine
from tervon.engines.registry import is_registered, register


def register_builtin_engines() -> None:
    """Safe to call repeatedly; only registers what is missing."""
    for engine in (IndicatorInventoryEngine(), PhishingEngine(), CodebaseEngine()):
        if not is_registered(engine.name):
            register(engine)


register_builtin_engines()
