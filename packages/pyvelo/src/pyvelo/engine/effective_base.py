from dataclasses import dataclass
from typing import Literal, Self

from pyvelo.engine.json import ABSENT, Absent, Json, Value, copy_json
from pyvelo.engine.paths import AtStep, FieldStep, Path, Step
from pyvelo.engine.places import Place, variant
from pyvelo.engine.schema import List, Object

type Origin = Literal["edge", "profile", "default"]

_INDEX_LIMIT = 2**32 - 1


@dataclass(frozen=True, slots=True)
class Here:
    path: Path
    origins: dict[Path, Origin]

    def child(self, step: Step | str | int) -> Self:
        match step:
            case str():
                step = FieldStep(step)
            case int():
                step = AtStep(step)
            case _:
                pass
        return type(self)(self.path.child(step), self.origins)

    def below(self, wires: tuple[str, ...]) -> Self:
        steps = (*self.path.steps, *(FieldStep(w) for w in wires))
        return type(self)(Path(steps), self.origins)

    def mark(self, origin: Origin) -> None:
        self.origins[self.path] = origin

    def take(self, value: Value, origin: Origin) -> Value:
        if isinstance(value, Absent):
            return ABSENT
        self.mark(origin)
        return copy_json(value)

    def either(self, mine: Value, theirs: Value) -> Value:
        if not isinstance(mine, Absent):
            return self.take(mine, "edge")
        return self.take(theirs, "profile")

    def pick(self, mine: Value, theirs: Value, default: Json) -> Json:
        found = self.either(mine, theirs)
        if isinstance(found, Absent):
            self.mark("default")
            return copy_json(default)
        return found

    def forget(self) -> None:
        size = len(self.path.steps)
        for path in [p for p in self.origins if p.steps[:size] == self.path.steps]:
            del self.origins[path]


def put(out: dict[str, Json], key: str, value: Value) -> None:
    if not isinstance(value, Absent):
        out[key] = value


def text(value: Value) -> str:
    match value:
        case Absent():
            return "undefined"
        case None:
            return "null"
        case bool():
            return "true" if value else "false"
        case str():
            return value
        case _:
            return str(value)


def item_object(node: List, item: Json) -> Object | None:
    chosen = variant(Place(Path(), node.item, None), item)
    found = None if chosen is None else chosen.node
    return found if isinstance(found, Object) else None


def selected(value: Value) -> bool:
    """The VCO's reading of a selector flag: true, 1, "1" or any-case "true"."""
    match value:
        case bool():
            return value
        case int() | float():
            return value == 1
        case str():
            return value == "1" or value.lower() == "true"
        case _:
            return False


def without(value: dict[str, Json], *keys: str) -> dict[str, Json]:
    return {k: copy_json(v) for k, v in value.items() if k not in keys}


def flag(value: Json) -> Json:
    return None if value is None else selected(value)


def key_text(value: Value) -> str:
    """A value as the text key the VCO indexes it by."""
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return text(value)


def _index_like(key: str) -> bool:
    numeric = key.isascii() and key.isdigit()
    return numeric and str(int(key)) == key and int(key) < _INDEX_LIMIT


def enumerated[T](index: dict[str, T]) -> list[str]:
    """An index's keys in the VCO's order: array-index keys by number, then the rest."""
    numbered = sorted((k for k in index if _index_like(k)), key=int)
    return [*numbered, *(k for k in index if not _index_like(k))]
