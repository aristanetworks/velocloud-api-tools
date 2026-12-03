import functools
from collections.abc import Hashable
from dataclasses import dataclass

from pyvelo.engine.json import Json, is_dict
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path, Step
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, Object, schema_of
from pyvelo.engine.text import KeyValue

type Folded = tuple[tuple[str, object], ...]


@dataclass(frozen=True, slots=True)
class Footprint[F: Hashable]:
    creates: tuple[tuple[F, Path], ...]
    points_at: tuple[tuple[F, Path], ...]
    needs_before: tuple[tuple[F, Path], ...]


def fold_key(key: KeyValue) -> object:
    if isinstance(key, str):
        return key.lower()
    if isinstance(key, tuple):
        return tuple(k.lower() if isinstance(k, str) else k for k in key)
    return key


def _fold_step(step: Step) -> tuple[str, object]:
    match step:
        case FieldStep(wire=wire):
            return ("f", wire)
        case ItemStep(key=key):
            return ("i", fold_key(key))
        case AtStep(index=index):
            return ("a", index)
        case EntryStep(key=key):
            return ("e", key)


def fold(path: Path) -> Folded:
    return tuple(_fold_step(step) for step in path.steps)


def record_of(unit: Json) -> dict[str, Json]:
    return dict(unit) if is_dict(unit) else {}


def data_of(unit: Json) -> Json:
    return unit.get("data") if is_dict(unit) else None


@functools.cache
def root_of(module: str) -> Object:
    return schema_of(MODULE_ROOTS[module])


def scope_of(module: str) -> Scope:
    return Scope("profile", module)
