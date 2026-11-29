from bisect import bisect_left
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from typing import Literal, cast

from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    copy_json,
    is_dict,
    is_list,
    same_json,
)
from pyvelo.engine.normalize import (
    is_owned,
    is_readded,
    normal_default,
    normalize_at,
    own_order,
)
from pyvelo.engine.pairing import ListKeys, pair_items
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path, Step
from pyvelo.engine.places import (
    Place,
    Scope,
    entry_place,
    item_place,
    object_children,
    opaque_place,
    root_place,
    tuple_place,
    variant,
)
from pyvelo.engine.schema import ByValue, Keyed, List, Map, Object, Opaque, Tuple, Union
from pyvelo.engine.text import key_text


@dataclass(frozen=True, slots=True)
class Set:
    path: Path
    before: Value
    after: Value


@dataclass(frozen=True, slots=True)
class Add:
    path: Path
    item: Json
    after: ItemStep | AtStep | None


@dataclass(frozen=True, slots=True)
class Remove:
    path: Path
    item: Json


@dataclass(frozen=True, slots=True)
class Move:
    path: Path
    after: ItemStep | AtStep | None


@dataclass(frozen=True, slots=True)
class Replace:
    path: Path
    before: Value
    after: Value


type Edit = Set | Add | Remove | Move | Replace
type Rules = Literal["vco", "exact"]


class EditError(ValueError):
    edit: Edit
    reason: str

    def __init__(self, edit: Edit, reason: str) -> None:
        super().__init__(f"cannot apply {type(edit).__name__}: {reason}")
        self.edit = edit
        self.reason = reason


def _chosen(place: Place, value: Json) -> Place:
    found = variant(place, value)
    return Place(place.path, Opaque(), place.field) if found is None else found


def _children(place: Place, keys: Sequence[str]) -> list[tuple[str, Place]]:
    if not isinstance(place.node, Object):
        return [(key, opaque_place(place, FieldStep(key))) for key in keys]
    named: dict[str, Json] = dict.fromkeys(keys)
    return [
        (key, Place(place.path.child(FieldStep(key)), child.node, child.field))
        for key, child in object_children(place, named)
    ]


def _entry_key(node: Map, key: str) -> str | int:
    if node.key.types and all(t is int for t in node.key.types):
        try:
            number = int(key)
        except ValueError:
            return key
        return number if str(number) == key else key
    return key


def _item_child(place: Place, step: ItemStep | AtStep, index: int) -> Place:
    match place.node:
        case List():
            return item_place(place, step)
        case Tuple(items) if index < len(items):
            return tuple_place(place, index)
        case _:
            return opaque_place(place, step)


type _Trail = list[tuple[list[Json], int]]


@dataclass(slots=True)
class _Applier:
    scope: Scope
    cache: dict[int, tuple[list[Json], ListKeys]] = field(default_factory=dict)

    def keys(self, place: Place, items: list[Json]) -> ListKeys:
        found = self.cache.get(id(items))
        if found is not None and found[0] is items:
            return found[1]
        made = ListKeys(place, items, self.scope)
        self.cache[id(items)] = (items, made)
        return made

    def known(self, items: list[Json]) -> ListKeys | None:
        found = self.cache.get(id(items))
        return found[1] if found is not None and found[0] is items else None

    def index(self, place: Place, items: list[Json], step: Step, edit: Edit) -> int:
        match step:
            case AtStep(index) if 0 <= index < len(items):
                return index
            case AtStep(index):
                raise EditError(edit, f"no position #{index}")
            case ItemStep(key):
                found = (
                    self.keys(place, items).find(items, key)
                    if isinstance(place.node, List)
                    else None
                )
                if found is None:
                    raise EditError(edit, f"no item [{key_text(key)}]")
                return found
            case _:
                raise EditError(edit, "a list step is needed")

    def below(
        self, place: Place, value: Json, step: Step, edit: Edit, trail: _Trail
    ) -> tuple[Place, Json]:
        match step:
            case FieldStep(key):
                if not is_dict(value) or key not in value:
                    raise EditError(edit, f"no key {key!r}")
                return _children(place, (key,))[0][1], value[key]
            case EntryStep(key):
                if not is_dict(value) or str(key) not in value:
                    raise EditError(edit, f"no entry {key!r}")
                child = (
                    entry_place(place, key)
                    if isinstance(place.node, Map)
                    else opaque_place(place, step)
                )
                return child, value[str(key)]
            case AtStep() | ItemStep():
                if not is_list(value):
                    raise EditError(edit, "not a list")
                index = self.index(place, value, step, edit)
                if isinstance(place.node, List):
                    trail.append((value, index))
                return _item_child(place, step, index), value[index]

    def walk(
        self, place: Place, value: Json, steps: Sequence[Step], edit: Edit
    ) -> tuple[Place, Json, _Trail]:
        trail: _Trail = []
        for step in steps:
            place, value = self.below(_chosen(place, value), value, step, edit, trail)
        return _chosen(place, value), value, trail

    def put(
        self, place: Place, holder: Json, step: Step, after: Value, edit: Edit
    ) -> tuple[list[Json], int] | None:
        match step:
            case FieldStep(key) | EntryStep(key):
                name = str(key)
                if not is_dict(holder):
                    raise EditError(edit, "not an object")
                if isinstance(after, Absent):
                    if name not in holder:
                        raise EditError(edit, f"no key {name!r}")
                    del holder[name]
                else:
                    holder[name] = copy_json(after)
                return None
            case AtStep() | ItemStep():
                if not is_list(holder):
                    raise EditError(edit, "not a list")
                if isinstance(after, Absent):
                    raise EditError(edit, "an item is removed, not set to nothing")
                index = self.index(place, holder, step, edit)
                holder[index] = copy_json(after)
                return (holder, index) if isinstance(place.node, List) else None

    def remove(self, place: Place, holder: Json, step: Step, edit: Edit) -> None:
        if not is_list(holder):
            raise EditError(edit, "not a list")
        index = self.index(place, holder, step, edit)
        del holder[index]
        keys = self.known(holder)
        if keys is not None:
            keys.pop(index)

    def move(self, place: Place, holder: Json, edit: Move) -> None:
        if not is_list(holder):
            raise EditError(edit, "not a list")
        source = self.index(place, holder, edit.path.steps[-1], edit)
        at = -1 if edit.after is None else self.index(place, holder, edit.after, edit)
        if at == source:
            raise EditError(edit, "an item cannot go after itself")
        target = at + 1 if at < source else at
        holder.insert(target, holder.pop(source))
        keys = self.known(holder)
        if keys is not None:
            keys.move(source, target)

    def add(self, place: Place, holder: Json, edit: Add) -> None:
        if not is_list(holder):
            raise EditError(edit, "not a list")
        at = -1 if edit.after is None else self.index(place, holder, edit.after, edit)
        holder.insert(at + 1, copy_json(edit.item))
        keys = self.known(holder)
        if keys is not None:
            keys.insert(holder, at + 1)

    def run(self, place: Place, value: Json, steps: Sequence[Step], edit: Edit) -> Json:
        if isinstance(edit, Add):
            holder_place, holder, trail = self.walk(place, value, steps, edit)
            self.add(holder_place, holder, edit)
        elif not steps:
            if isinstance(edit, Set | Replace) and not isinstance(edit.after, Absent):
                return copy_json(edit.after)
            raise EditError(edit, "the whole value cannot be removed or moved")
        else:
            holder_place, holder, trail = self.walk(place, value, steps[:-1], edit)
            match edit:
                case Set(after=after) | Replace(after=after):
                    changed = self.put(holder_place, holder, steps[-1], after, edit)
                    if changed is not None:
                        trail.append(changed)
                case Remove():
                    self.remove(holder_place, holder, steps[-1], edit)
                case Move():
                    self.move(holder_place, holder, edit)
        for items, index in trail:
            keys = self.known(items)
            if keys is not None:
                keys.refresh(items, index)
        return value


def apply(root: Object, edits: Sequence[Edit], doc: Json, scope: Scope) -> Json:
    applier = _Applier(scope)
    work = copy_json(doc)
    for edit in edits:
        work = applier.run(root_place(root), work, edit.path.steps, edit)
    return work


def _longest_run(seq: Sequence[int]) -> set[int]:
    tails: list[int] = []
    ends: list[int] = []
    back = [-1] * len(seq)
    for position, value in enumerate(seq):
        n = bisect_left(tails, value)
        if n:
            back[position] = ends[n - 1]
        if n == len(tails):
            tails.append(value)
            ends.append(position)
        else:
            tails[n] = value
            ends[n] = position
    found: set[int] = set()
    position = ends[-1] if ends else -1
    while position >= 0:
        found.add(seq[position])
        position = back[position]
    return found


def _at(edit: Edit, depth: int, step: ItemStep | AtStep) -> Edit:
    steps = edit.path.steps
    if steps[depth] == step:
        return edit
    return replace(edit, path=Path((*steps[:depth], step, *steps[depth + 1 :])))


@dataclass(slots=True)
class _ListRun:
    place: Place
    items: list[Json]
    scope: Scope
    slots: list[int]
    built: ListKeys | None = None

    @property
    def keys(self) -> ListKeys:
        if self.built is None:
            self.built = ListKeys(self.place, self.items, self.scope)
        return self.built

    def step(self, position: int) -> ItemStep | AtStep:
        return self.keys.step(self.items, position)

    def after(self, position: int) -> ItemStep | AtStep | None:
        return None if position < 0 else self.step(position)

    def position(self, slot: int | None) -> int:
        return -1 if slot is None else self.slots.index(slot)

    def pop(self, position: int) -> None:
        keys = self.keys
        del self.slots[position]
        del self.items[position]
        keys.pop(position)

    def insert(self, position: int, slot: int, item: Json) -> None:
        keys = self.keys
        self.slots.insert(position, slot)
        self.items.insert(position, item)
        keys.insert(self.items, position)

    def move(self, source: int, at: int) -> None:
        keys = self.keys
        target = at + 1 if at < source else at
        self.slots.insert(target, self.slots.pop(source))
        self.items.insert(target, self.items.pop(source))
        keys.move(source, target)


@dataclass(frozen=True, slots=True)
class _Differ:
    scope: Scope
    vco: bool

    def same(self, place: Place, a: Json, b: Json) -> bool:
        if same_json(a, b):
            return True
        return self.vco and same_json(
            normalize_at(place, a, self.scope), normalize_at(place, b, self.scope)
        )

    def value(self, place: Place, a: Json, b: Json) -> list[Edit]:
        if isinstance(place.node, Union):
            chosen_a, chosen_b = variant(place, a), variant(place, b)
            if chosen_a is None or chosen_b is None or chosen_a.node != chosen_b.node:
                return [] if self.same(place, a, b) else [Replace(place.path, a, b)]
            edits = self.within(chosen_a, a, b)
            if self.vco and edits and not self.keeps(place, chosen_b, a, edits):
                return [Replace(place.path, a, b)]
            return edits
        return self.within(place, a, b)

    def keeps(self, place: Place, chosen: Place, a: Json, edits: list[Edit]) -> bool:
        depth = len(place.path.steps)
        applier = _Applier(self.scope)
        result = copy_json(a)
        for edit in edits:
            result = applier.run(place, result, edit.path.steps[depth:], edit)
        found = variant(place, result)
        return found is not None and found.node == chosen.node

    def within(self, place: Place, a: Json, b: Json) -> list[Edit]:
        node = place.node
        if isinstance(node, Object) and is_dict(a) and is_dict(b):
            return self.in_object(place, a, b)
        if isinstance(node, List) and is_list(a) and is_list(b):
            return self.in_list(place, node, a, b)
        if isinstance(node, Map) and is_dict(a) and is_dict(b):
            return self.in_map(place, node, a, b)
        if isinstance(node, Tuple) and is_list(a) and is_list(b):
            return self.in_tuple(place, node, a, b)
        return [] if self.same(place, a, b) else [Set(place.path, a, b)]

    def quiet(self, place: Place, before: Value, after: Value) -> bool:
        if not self.vco:
            return False
        present = cast("Json", after if isinstance(before, Absent) else before)
        default = normal_default(place, self.scope)
        if not isinstance(default, Absent) and same_json(
            normalize_at(place, present, self.scope), default
        ):
            return True
        return isinstance(after, Absent) and is_readded(place, self.scope)

    def in_object(
        self, place: Place, a: dict[str, Json], b: dict[str, Json]
    ) -> list[Edit]:
        edits: list[Edit] = []
        keys = [*b, *(key for key in a if key not in b)]
        for key, child in _children(place, keys):
            if self.vco and is_owned(child, self.scope):
                continue
            before: Value = a.get(key, ABSENT)
            after: Value = b.get(key, ABSENT)
            if isinstance(before, Absent) or isinstance(after, Absent):
                if not self.quiet(child, before, after):
                    edits.append(Set(child.path, before, after))
            else:
                edits.extend(self.value(child, before, after))
        return edits

    def in_map(
        self, place: Place, node: Map, a: dict[str, Json], b: dict[str, Json]
    ) -> list[Edit]:
        edits: list[Edit] = []
        for key in [*b, *(key for key in a if key not in b)]:
            child = entry_place(place, _entry_key(node, key))
            if key in a and key in b:
                edits.extend(self.value(child, a[key], b[key]))
            else:
                before: Value = a.get(key, ABSENT)
                after: Value = b.get(key, ABSENT)
                edits.append(Set(child.path, before, after))
        return edits

    def in_tuple(
        self, place: Place, node: Tuple, a: list[Json], b: list[Json]
    ) -> list[Edit]:
        if len(a) != len(b):
            return [] if self.same(place, a, b) else [Replace(place.path, a, b)]
        edits: list[Edit] = []
        for index, (x, y) in enumerate(zip(a, b, strict=True)):
            child = (
                tuple_place(place, index)
                if index < len(node.items)
                else opaque_place(place, AtStep(index))
            )
            edits.extend(self.value(child, x, y))
        return edits

    def in_list(
        self, place: Place, node: List, a: list[Json], b: list[Json]
    ) -> list[Edit]:
        matching = pair_items(place, a, b, self.scope)
        if matching.whole:
            return [] if self.same(place, a, b) else [Replace(place.path, a, b)]
        run = _ListRun(place, list(a), self.scope, list(range(len(a))))
        tracked = isinstance(node.identity, Keyed | ByValue)
        edits: list[Edit] = []
        for i, j in matching.pairs:
            edits.extend(self.paired(run, i, b[j], tracked=tracked))
        for i in reversed(matching.only_a):
            position = run.position(i)
            edits.append(Remove(place.path.child(run.step(position)), a[i]))
            run.pop(position)
        edits.extend(self.placed(run, len(a), b, {j: i for i, j in matching.pairs}))
        return edits

    def paired(self, run: _ListRun, i: int, b: Json, *, tracked: bool) -> list[Edit]:
        a = run.items[i]
        inner = self.value(item_place(run.place, AtStep(i)), a, b)
        if not inner or not tracked:
            return inner
        step = run.step(i)
        depth = len(run.place.path.steps)
        applier = _Applier(self.scope)
        local: Value = ABSENT
        edits: list[Edit] = []
        for found in inner:
            edit = _at(found, depth, step)
            edits.append(edit)
            rest = edit.path.steps[depth + 1 :]
            if not isinstance(edit, Set | Replace) or not all(
                isinstance(s, FieldStep) for s in rest
            ):
                continue
            local = applier.run(
                item_place(run.place, step),
                copy_json(a) if isinstance(local, Absent) else local,
                rest,
                edit,
            )
            run.items[i] = local
            run.keys.refresh(run.items, i)
            step = run.step(i)
        return edits

    def placed(
        self, run: _ListRun, size: int, b: list[Json], paired: dict[int, int]
    ) -> list[Edit]:
        ordered = self.vco and own_order(run.place)
        staying = (
            set()
            if ordered
            else _longest_run([paired[j] for j in range(len(b)) if j in paired])
        )
        edits: list[Edit] = []
        previous: int | None = None
        for j, item in enumerate(b):
            i = paired.get(j)
            if i is None:
                at = len(run.slots) - 1 if ordered else run.position(previous)
                edits.append(Add(run.place.path, item, run.after(at)))
                slot = size + j
                run.insert(at + 1, slot, item)
            else:
                slot = i
                if not ordered and i not in staying:
                    source = run.position(i)
                    at = run.position(previous)
                    edits.append(
                        Move(run.place.path.child(run.step(source)), run.after(at))
                    )
                    run.move(source, at)
            previous = slot
        return edits


def diff_at(
    place: Place, a: Json, b: Json, scope: Scope, rules: Rules = "vco"
) -> tuple[Edit, ...]:
    return tuple(_Differ(scope, vco=rules == "vco").value(place, a, b))


def diff(
    root: Object, a: Json, b: Json, scope: Scope, rules: Rules = "vco"
) -> tuple[Edit, ...]:
    return diff_at(root_place(root), a, b, scope, rules)
