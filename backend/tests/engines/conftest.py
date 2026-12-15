from collections.abc import Iterator

import pytest

from tervon.engines import registry


@pytest.fixture(autouse=True)
def _restore_registry() -> Iterator[None]:
    """Tests here may clear or extend the registry; put it back so nothing leaks."""
    saved = dict(registry._ENGINES)
    yield
    registry._ENGINES.clear()
    registry._ENGINES.update(saved)
