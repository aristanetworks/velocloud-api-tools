from collections.abc import Callable, Generator, Mapping
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path
from typing import Final

from pyvelo.core.json import Json
from pyvelo.manage.flatten import FieldPath, Flat
from pyvelo.manage.state_store import Store


def flat(leaves: Mapping[FieldPath, Json]) -> Flat:
    return Flat(leaves, frozenset())


@contextmanager
def _in_memory(_root: Path) -> Generator[Store]:
    yield Store()


type OpenStore = Callable[[Path], AbstractContextManager[Store]]
STORES: Final[Mapping[str, OpenStore]] = {"memory": _in_memory}
