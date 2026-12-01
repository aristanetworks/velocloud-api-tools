import functools
import json
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from importlib.resources import files
from typing import Final, Literal, cast, final

from pyvelo.engine import choices
from pyvelo.engine.compose import compose
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    copy_json,
    is_dict,
    is_list,
    same_json,
)
from pyvelo.engine.names import NameLookup, service_named
from pyvelo.engine.owned import PatternStep, nest
from pyvelo.engine.pairing import ListKeys
from pyvelo.engine.paths import AtStep, FieldStep, Path, Step
from pyvelo.engine.places import Place, Scope, field_place, item_place, root_place
from pyvelo.engine.places import variant as place_variant
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import List, NetworkServiceIdentity, Object
from pyvelo.engine.templates import PACKAGE, Declared, declaration, held_at, pattern

TABLE: Final[tuple[Declared, ...]] = (
    Declared("QOS", "both", "segments[*].rules", "qos/templates/repairs.json"),
)

type RepairKind = Literal["hubs_auto", "nsd_via_edge_auto", "nsd_kind_layout"]
type Steps = tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Repair:
    """A stored item to repair: what was found, and the document that fixes it."""

    path: Path
    kind: RepairKind
    reason: Json
    fix: Json | None


@dataclass(frozen=True, slots=True)
class _Declared:
    kind: RepairKind
    when: tuple[tuple[Steps, Json], ...]
    listed: Steps | None
    held: str | None
    held_with: Json
    other_kind: bool
    reason: str
    fix: Json


def _steps(text: str) -> Steps:
    return tuple(text.split("."))


def _leaves(patch: Json, steps: Steps = ()) -> Iterator[tuple[Steps, Json]]:
    if is_dict(patch) and patch:
        for key, below in patch.items():
            yield from _leaves(below, (*steps, key))
    elif steps:
        yield steps, patch


def _declared(entry: dict[str, Json]) -> _Declared:
    names = cast("dict[str, Json]", entry["names"])
    listed = names.get("listed")
    return _Declared(
        cast("RepairKind", entry["kind"]),
        tuple(_leaves(entry["when"])),
        _steps(listed) if isinstance(listed, str) else None,
        cast("str | None", names.get("held")),
        names.get("with", {}),
        names.get("kind") == "other",
        cast("str", entry["reason"]),
        entry["fix"],
    )


@functools.cache
def loaded(file: str) -> tuple[_Declared, ...]:
    text = files(PACKAGE).joinpath(file).read_text(encoding="utf-8")
    data = cast("dict[str, list[dict[str, Json]]]", json.loads(text))
    return tuple(_declared(entry) for entry in data["repairs"])


def _merged(body: Json, over: Json) -> Json:
    if not (is_dict(body) and is_dict(over)):
        return copy_json(over)
    result = dict(body)
    for key, below in over.items():
        result[key] = _merged(result.get(key), below)
    return result


def _filled(fix: Json, names: list[Json]) -> Json:
    if is_dict(fix):
        return {key: _filled(below, names) for key, below in fix.items()}
    if fix == "{names}":
        return copy_json(names)
    if fix == "{name}":
        return names[0]
    return fix


type _Lookup = tuple[str, NameLookup]


def _other_kind(
    choice: str, place: Place, scope: Scope, stored: Json, found: _Lookup
) -> bool:
    name, names = found
    by_type = choices.kinds(place, scope, choice)
    try:
        target = service_named(names, NetworkServiceIdentity, name, tuple(by_type))
    except LookupError:
        return False
    kind = by_type.get(cast("NetworkServiceIdentity", target).type_)
    return kind != choices.held_kind(place, scope, stored, choice)


def _names(
    found: _Declared,
    place: Place,
    scope: Scope,
    stored: dict[str, Json],
    names: NameLookup | None,
) -> list[Json] | None:
    obj = cast("Object", place.node)
    if found.listed is not None:
        listed = held_at(obj, stored, found.listed)
        items = listed if is_list(listed) else []
        return [
            name
            if is_dict(item) and isinstance(name := item.get("name"), str)
            else None
            for item in items
        ]
    choice = cast("str", found.held)
    body = _merged(stored, found.held_with)
    name = choices.held(place, scope, body).get(choice)
    if not isinstance(name, str):
        return None
    if found.other_kind and (
        names is None or not _other_kind(choice, place, scope, body, (name, names))
    ):
        return None
    return [name]


def _found(
    found: _Declared,
    place: Place,
    scope: Scope,
    stored: Json,
    names: NameLookup | None,
) -> tuple[Json, Json | None] | None:
    if not is_dict(stored):
        return None
    obj = cast("Object", place.node)
    if not all(same_json(held_at(obj, stored, s), v) for s, v in found.when):
        return None
    given = _names(found, place, scope, stored, names)
    if given is None:
        return None
    reason: Json = given if found.listed is not None else given[0]
    fixable = bool(given) and all(isinstance(name, str) for name in given)
    return {found.reason: reason}, _filled(found.fix, given) if fixable else None


def _table(place: Place, scope: Scope) -> tuple[_Declared, ...]:
    row = declaration(TABLE, place, scope)
    return () if row is None or not isinstance(place.node, Object) else loaded(row.file)


@final
class _Keyed:
    def __init__(self, place: Place, items: list[Json], scope: Scope) -> None:
        self._place: Place = place
        self._items: list[Json] = items
        self._scope: Scope = scope
        self._keys: ListKeys | None = None

    def step(self, index: int) -> Step:
        if self._keys is None:
            self._keys = ListKeys(self._place, self._items, self._scope)
        return self._keys.step(self._items, index)


type _Trail = tuple[Step | Callable[[], Step], ...]


@final
class _Walk:
    def __init__(self, scope: Scope, names: NameLookup | None) -> None:
        self.scope: Scope = scope
        self.names: NameLookup | None = names
        self.found: list[Repair] = []

    def descend(
        self, place: Place, value: Json, ahead: tuple[PatternStep, ...], trail: _Trail
    ) -> None:
        chosen = place_variant(place, value)
        if chosen is None:
            return
        if not ahead:
            self.items(chosen, value, trail)
        elif isinstance(head := ahead[0], FieldStep):
            self.field(chosen, value, head, (ahead[1:], trail))
        elif isinstance(chosen.node, List) and is_list(value):
            keyed = _Keyed(chosen, value, self.scope)
            for index, item in enumerate(value):
                at = item_place(chosen, AtStep(index))
                step = functools.partial(keyed.step, index)
                self.descend(at, item, ahead[1:], (*trail, step))

    def field(
        self,
        place: Place,
        value: Json,
        head: FieldStep,
        onward: tuple[tuple[PatternStep, ...], _Trail],
    ) -> None:
        if not (isinstance(place.node, Object) and is_dict(value)):
            return
        named = place.node.by_wire_or_key.get(head.wire)
        held = ABSENT if named is None else named.held_value(value)
        if named is not None and not isinstance(held, Absent):
            ahead, trail = onward
            self.descend(field_place(place, named), held, ahead, (*trail, head))

    def items(self, place: Place, value: Json, trail: _Trail) -> None:
        if not (isinstance(place.node, List) and is_list(value)):
            return
        keyed = _Keyed(place, value, self.scope)
        for index, item in enumerate(value):
            at = item_place(place, AtStep(index))
            for found in _table(at, self.scope):
                hit = _found(found, at, self.scope, item, self.names)
                if hit is None:
                    continue
                step = keyed.step(index)
                path = Path(tuple(s() if callable(s) else s for s in (*trail, step)))
                reason, fix = hit
                fixed = None if fix is None else nest(path, fix)
                self.found.append(Repair(path, found.kind, reason, fixed))


def stored_repairs(
    root: Object, stored: Json, scope: Scope, names: NameLookup | None = None
) -> tuple[Repair, ...]:
    """The repairs a stored module needs, each with the document that fixes it."""
    walk = _Walk(scope, names)
    for row in TABLE:
        if row.module == scope.module and row.layer in {"both", scope.layer}:
            ahead = pattern(row.module, row.place).steps
            walk.descend(root_place(root), stored, ahead, ())
    return tuple(walk.found)


def repair_document(root: Object, repairs: Sequence[Repair]) -> Json:
    """One document of every fix, refusing two fixes of one item."""
    kinds: dict[Path, RepairKind] = {}
    fixes: list[Json] = []
    for repair in repairs:
        if repair.fix is None:
            continue
        if repair.path in kinds:
            both: list[Json] = [kinds[repair.path], repair.kind]
            raise DocumentError(repair.path, "compose", {"repairs": both})
        kinds[repair.path] = repair.kind
        fixes.append(repair.fix)
    while len(fixes) > 1:
        pairs = range(0, len(fixes) - 1, 2)
        paired = [compose(root, fixes[i], fixes[i + 1]) for i in pairs]
        fixes = [*paired, *fixes[len(paired) * 2 :]]
    return fixes[0] if fixes else {}
