from bisect import bisect_left
from collections.abc import Callable, Collection, Sequence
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
    holds_default,
    is_owned,
    is_readded,
    normalize_at,
    own_order,
)
from pyvelo.engine.pairing import ListKeys, alt_of, key_fields, key_of, pair_items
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
from pyvelo.engine.text import KeyValue, key_text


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
    # Post-write recovery can recreate an item the server dropped.
    item: Value = field(default=ABSENT, compare=False, repr=False)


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
    owned: dict[int, Json] | None = None
    positions: dict[int, tuple[list[Json], dict[int, int]]] = field(
        default_factory=dict
    )

    def own(self, value: Json) -> Json:
        if self.owned is None or self.owned.get(id(value)) is value:
            return value
        if is_dict(value):
            made: Json = dict(value)
        elif is_list(value):
            made = list(value)
        else:
            return value
        self.owned[id(made)] = made
        return made

    def field_of(self, holder: dict[str, Json], key: str) -> Json:
        if self.owned is not None:
            holder[key] = self.own(holder[key])
        return holder[key]

    def item_of(self, holder: list[Json], index: int) -> Json:
        if self.owned is not None:
            holder[index] = self.own(holder[index])
        return holder[index]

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
                return _children(place, (key,))[0][1], self.field_of(value, key)
            case EntryStep(key):
                if not is_dict(value) or str(key) not in value:
                    raise EditError(edit, f"no entry {key!r}")
                child = (
                    entry_place(place, key)
                    if isinstance(place.node, Map)
                    else opaque_place(place, step)
                )
                return child, self.field_of(value, str(key))
            case AtStep() | ItemStep():
                if not is_list(value):
                    raise EditError(edit, "not a list")
                index = self.index(place, value, step, edit)
                if isinstance(place.node, List):
                    trail.append((value, index))
                return _item_child(place, step, index), self.item_of(value, index)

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
                _ = self.positions.pop(id(holder), None)
                return (holder, index) if isinstance(place.node, List) else None

    def remove(self, place: Place, holder: Json, step: Step, edit: Edit) -> None:
        if not is_list(holder):
            raise EditError(edit, "not a list")
        index = self.index(place, holder, step, edit)
        del holder[index]
        _ = self.positions.pop(id(holder), None)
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
        _ = self.positions.pop(id(holder), None)
        keys = self.known(holder)
        if keys is not None:
            keys.move(source, target)

    def add(self, place: Place, holder: Json, edit: Add) -> None:
        if not is_list(holder):
            raise EditError(edit, "not a list")
        at = -1 if edit.after is None else self.index(place, holder, edit.after, edit)
        holder.insert(at + 1, copy_json(edit.item))
        _ = self.positions.pop(id(holder), None)
        keys = self.known(holder)
        if keys is not None:
            keys.insert(holder, at + 1)

    def run(self, place: Place, value: Json, steps: Sequence[Step], edit: Edit) -> Json:
        value = self.own(value)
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


def apply_shared(root: Object, edits: Sequence[Edit], doc: Json, scope: Scope) -> Json:
    """Apply the edits to a new value that shares with doc what they leave alone."""
    applier = _Applier(scope, owned={})
    work = doc
    for edit in edits:
        work = applier.run(root_place(root), work, edit.path.steps, edit)
    return work


class Locator:
    """Places in one value, its list keys read once and kept as its edits change it."""

    def __init__(self, root: Object, value: Json, scope: Scope) -> None:
        self.root: Object = root
        self.value: Json = value
        self.applier: _Applier = _Applier(scope)

    def place_at(self, path: Path) -> Place | None:
        edit = Move(path, None)
        try:
            return self.applier.walk(
                root_place(self.root), self.value, path.steps, edit
            )[0]
        except EditError:
            return None

    def value_at(self, path: Path) -> Value:
        try:
            return self.applier.walk(
                root_place(self.root), self.value, path.steps, Move(path, None)
            )[1]
        except EditError:
            return ABSENT

    def keys(self, place: Place, items: list[Json]) -> ListKeys:
        return self.applier.keys(place, items)

    def index(
        self, place: Place, items: list[Json], step: ItemStep | AtStep
    ) -> int | None:
        try:
            return self.applier.index(place, items, step, Move(place.path, None))
        except EditError:
            return None

    def change(self, edit: Edit) -> None:
        self.value = self.applier.run(
            root_place(self.root), self.value, edit.path.steps, edit
        )

    def position(self, items: list[Json], item: Json, hint: int) -> int | None:
        """The index of the object *item* in *items*, found by identity."""
        for near in (hint, hint - 1, hint + 1):
            if 0 <= near < len(items) and items[near] is item:
                return near
        found = self.applier.positions.get(id(items))
        if found is None or found[0] is not items:
            found = (items, {id(held): i for i, held in enumerate(items)})
            self.applier.positions[id(items)] = found
        return found[1].get(id(item))


def place_at(root: Object, value: Json, path: Path, scope: Scope) -> Place | None:
    """The place a path names in a value, or None where the value lacks it."""
    return Locator(root, value, scope).place_at(path)


@dataclass(frozen=True, slots=True)
class Clash:
    path: Path
    before: Value
    after: Value
    stored: Value


def _list_of(edit: Edit) -> Path | None:
    match edit:
        case Add():
            return edit.path
        case Move() | Remove():
            return Path(edit.path.steps[:-1])
        case _:
            return None


def _within(path: Path, outer: frozenset[Path]) -> bool:
    return any(Path(path.steps[:end]) in outer for end in range(len(path.steps) + 1))


def rename_of(
    edit: Edit, listing_at: Callable[[Path], Place | None]
) -> tuple[Path, Path] | None:
    """The item a Set of its key field renames, and the item's renamed path."""
    if not isinstance(edit, Set | Replace):
        return None
    steps, after = edit.path.steps, edit.after
    if not isinstance(after, str | int) or isinstance(after, bool):
        return None
    at = next(
        (
            i
            for i in range(len(steps) - 1, -1, -1)
            if not isinstance(steps[i], FieldStep)
        ),
        None,
    )
    if at is None or not isinstance(steps[at], ItemStep) or at == len(steps) - 1:
        return None
    listing = listing_at(Path(steps[:at]))
    chains = None if listing is None else key_fields(listing)
    tail = tuple(cast("FieldStep", step).wire for step in steps[at + 1 :])
    if chains is None or tail not in {tuple(f.wire for f in c) for c in chains}:
        return None
    return Path(steps[: at + 1]), Path((*steps[:at], ItemStep(after)))


@dataclass(slots=True)
class _Checked:
    root: Object
    scope: Scope
    drifted: frozenset[Path]
    exact: frozenset[Path]
    applier: _Applier
    unplaced: frozenset[Path] = frozenset()
    shared: frozenset[Move] = frozenset()
    renames: tuple[Set | Replace, ...] = ()
    clashes: list[Clash] = field(default_factory=list[Clash])
    pending: dict[Path, set[str]] = field(default_factory=dict[Path, set[str]])

    def alike(self, place: Place, step: Step | None, a: Value, b: Value) -> bool:
        if isinstance(a, Absent) or isinstance(b, Absent):
            if not isinstance(step, FieldStep | EntryStep):
                return isinstance(a, Absent) and isinstance(b, Absent)
            key = step.wire if isinstance(step, FieldStep) else str(step.key)
            was = {} if isinstance(a, Absent) else {key: a}
            now = {} if isinstance(b, Absent) else {key: b}
            return not differs(place, was, now, self.scope)
        below = place if step is None else self.below(place, step)
        return not differs(below, a, b, self.scope)

    @staticmethod
    def below(place: Place, step: Step) -> Place:
        match step:
            case FieldStep(key):
                return _children(place, (key,))[0][1]
            case EntryStep(key) if isinstance(place.node, Map):
                return entry_place(place, key)
            case EntryStep():
                return opaque_place(place, step)
            case AtStep(index):
                return _item_child(place, step, index)
            case ItemStep():
                return _item_child(place, step, 0)

    def held(self, place: Place, holder: Json, step: Step, edit: Edit) -> Value:
        match step:
            case FieldStep(key) | EntryStep(key):
                name = str(key)
                return holder[name] if is_dict(holder) and name in holder else ABSENT
            case AtStep() | ItemStep():
                if not is_list(holder):
                    return ABSENT
                try:
                    return holder[self.applier.index(place, holder, step, edit)]
                except EditError:
                    return ABSENT

    def reach(
        self, work: Json, steps: Sequence[Step], edit: Edit
    ) -> tuple[Place, Json] | None:
        found = self.walked(work, steps, edit)
        if found is None or (self.pending and self.hides(work, steps, edit)):
            return None
        return found

    def walked(
        self, work: Json, steps: Sequence[Step], edit: Edit
    ) -> tuple[Place, Json] | None:
        try:
            place, holder, _ = self.applier.walk(
                root_place(self.root), work, steps, edit
            )
        except EditError:
            return None
        return place, holder

    def hides(self, work: Json, steps: Sequence[Step], edit: Edit) -> bool:
        """Whether the path passes through an item a later Add brings, by logical ID."""
        for at, step in enumerate(steps):
            alts = self.pending.get(Path(tuple(steps[:at])))
            if not alts or not isinstance(step, ItemStep):
                continue
            found = self.walked(work, steps[:at], edit)
            if found is None:
                continue
            item = self.held(found[0], found[1], step, edit)
            alt = (
                None if isinstance(item, Absent) else alt_of(found[0], item, self.scope)
            )
            if alt is not None and key_text(alt) in alts:
                return True
        return False

    def adds(self, work: Json, edit: Add) -> str | None:
        found = self.walked(work, edit.path.steps, edit)
        if found is None or not isinstance(found[0].node, List):
            return None
        alt = alt_of(found[0], edit.item, self.scope)
        return None if alt is None else key_text(alt)

    def clash(self, path: Path, before: Value, after: Value, stored: Value) -> None:
        self.clashes.append(Clash(path, before, after, stored))

    def judge(self, work: Json, edit: Edit) -> Edit | None:
        match edit:
            case Set(before=before, after=after) | Replace(before=before, after=after):
                return self.value(work, edit, before, after)
            case Remove():
                return self.removed(work, edit)
            case Add():
                return self.added(work, edit)
            case Move():
                return self.moved(work, edit)

    def value(
        self, work: Json, edit: Set | Replace, before: Value, after: Value
    ) -> Edit | None:
        steps = edit.path.steps
        if not steps:
            place, step, stored = root_place(self.root), None, cast("Value", work)
        else:
            found = self.reach(work, steps[:-1], edit)
            if found is None:
                if not isinstance(after, Absent) and not self.renamed(work, edit):
                    self.clash(edit.path, before, after, ABSENT)
                return None
            place, step = found[0], steps[-1]
            if not _fits(found[1], step):
                if not isinstance(after, Absent):
                    self.clash(edit.path, before, after, cast("Value", found[1]))
                return None
            stored = self.held(place, found[1], step, edit)
        if self.alike(place, step, stored, after):
            return None
        if self.alike(place, step, stored, before):
            return edit
        self.clash(edit.path, before, after, stored)
        return None

    def renamed(self, work: Json, edit: Set | Replace) -> bool:
        def listing_at(listing: Path) -> Place | None:
            found = self.reach(work, listing.steps, edit)
            return None if found is None else found[0]

        rename = rename_of(edit, listing_at)
        if rename is None:
            return False
        steps, (item, renamed) = edit.path.steps, rename
        found = self.reach(work, (*renamed.steps, *steps[len(item.steps) : -1]), edit)
        if found is None:
            return False
        held = self.held(found[0], found[1], steps[-1], edit)
        return self.alike(found[0], steps[-1], held, edit.after)

    def removed(self, work: Json, edit: Remove) -> Edit | None:
        steps = edit.path.steps
        found = self.reach(work, steps[:-1], edit)
        if found is None:
            return None
        place, holder = found
        stored = self.held(place, holder, steps[-1], edit)
        if isinstance(stored, Absent):
            return self.followed(place, holder, edit)
        if isinstance(steps[-1], ItemStep) or self.alike(
            place, steps[-1], stored, edit.item
        ):
            return edit
        self.clash(edit.path, edit.item, ABSENT, stored)
        return None

    def followed(self, place: Place, holder: Json, edit: Remove) -> Remove | None:
        """The removal moved to the key the drift renamed the removed item to."""
        steps = edit.path.steps
        size = len(steps)
        if (
            not isinstance(steps[-1], ItemStep)
            or not self.renames
            or not is_list(holder)
        ):
            return None
        item_at = _item_child(place, steps[-1], 0)
        item, renamed = copy_json(edit.item), False
        for change in self.renames:
            tail = change.path.steps[size:]
            if change.path.steps[:size] != steps or not tail:
                continue
            try:
                item = self.applier.run(item_at, item, tail, change)
            except EditError:
                return None
            renamed = True
        key = key_of(place, item, self.scope) if renamed else None
        if key is None or key_text(key) == key_text(steps[-1].key):
            return None
        step = ItemStep(key)
        try:
            index = self.applier.index(place, holder, step, edit)
        except EditError:
            return None
        return replace(edit, path=Path(steps[:-1]).child(step), item=holder[index])

    def judged(self, place: Place, edit: Add | Move) -> bool:
        return not own_order(place) and not _within(edit.path, self.exact)

    def anchored(self, place: Place, holder: Json, edit: Add | Move) -> bool:
        if edit.after is None:
            return True
        return not isinstance(self.held(place, holder, edit.after, edit), Absent)

    def added(self, work: Json, edit: Add) -> Edit | None:
        found = self.reach(work, edit.path.steps, edit)
        holder = None if found is None else found[1]
        if found is None or not is_list(holder):
            self.clash(edit.path, ABSENT, edit.item, ABSENT)
            return None
        place = found[0]
        listed = isinstance(place.node, List)
        key = key_of(place, edit.item, self.scope) if listed else None
        at = edit.path if key is None else edit.path.child(ItemStep(key))
        index = (
            None if key is None else self.applier.keys(place, holder).find(holder, key)
        )
        if index is not None:
            if not self.alike(place, AtStep(index), holder[index], edit.item):
                self.clash(at, ABSENT, edit.item, holder[index])
            return None
        if self.anchored(place, holder, edit):
            placed = edit.after is not None and edit.path in self.drifted
            if not (placed and self.judged(place, edit)):
                return edit
        elif not self.judged(place, edit):
            return replace(edit, after=_last(place, holder, self.applier))
        if at in self.unplaced:
            return replace(edit, after=_last(place, holder, self.applier))
        self.clash(at, ABSENT, edit.item, ABSENT)
        return None

    def standing(
        self,
        work: Json,
        edit: Edit,
        added: dict[Path, list[Add]],
        keys: dict[Path, set[KeyValue | None]],
    ) -> bool:
        step = edit.path.steps[-1] if isinstance(edit, Remove) else None
        if not isinstance(step, ItemStep):
            return False
        listing = Path(edit.path.steps[:-1])
        if listing not in keys:
            found = self.reach(work, listing.steps, edit)
            keys[listing] = (
                {
                    key_of(found[0], other.item, self.scope)
                    for other in added.get(listing, ())
                }
                if found is not None
                else set()
            )
        return step.key in keys[listing]

    def moved(self, work: Json, edit: Move) -> Edit | None:
        steps = edit.path.steps
        found = self.reach(work, steps[:-1], edit)
        if found is None:
            return None
        place, holder = found
        stored = self.held(place, holder, steps[-1], edit)
        if isinstance(stored, Absent) or edit in self.shared:
            return None
        anchored = self.anchored(place, holder, edit)
        if not self.judged(place, edit):
            return edit if anchored else None
        if anchored and Path(steps[:-1]) not in self.drifted:
            return edit
        self.clash(edit.path, ABSENT, _step_json(edit.after), stored)
        return None


def _fits(holder: Json, step: Step) -> bool:
    if isinstance(step, FieldStep | EntryStep):
        return is_dict(holder)
    return is_list(holder)


def _last(
    place: Place, holder: list[Json], applier: _Applier
) -> ItemStep | AtStep | None:
    if not holder:
        return None
    if isinstance(place.node, List):
        return applier.keys(place, holder).step(holder, len(holder) - 1)
    return AtStep(len(holder) - 1)


def _step_json(step: ItemStep | AtStep | None) -> Json:
    match step:
        case None:
            return None
        case AtStep(index):
            return f"#{index}"
        case ItemStep(key):
            return key_text(key)


def drifted_lists(edits: Sequence[Edit], drift: Sequence[Edit]) -> frozenset[Path]:
    """The lists the drift adds to, moves in or removes from, shared edits aside."""
    removed = {edit.path for edit in edits if isinstance(edit, Remove)}
    moved = _shared_moves(edits, drift)
    return frozenset(
        at
        for edit in drift
        if isinstance(edit, Add | Move | Remove)
        and not (isinstance(edit, Remove) and edit.path in removed)
        and not (isinstance(edit, Move) and edit in moved)
        and (at := _list_of(edit)) is not None
    )


def _shared_moves(edits: Sequence[Edit], drift: Sequence[Edit]) -> frozenset[Move]:
    made = {edit for edit in drift if isinstance(edit, Move)}
    return frozenset(edit for edit in edits if isinstance(edit, Move) and edit in made)


def apply_checked(  # noqa: PLR0913 (the edits, what they apply to and how they are judged)
    root: Object,
    edits: Sequence[Edit],
    stored: Json,
    scope: Scope,
    *,
    drift: Sequence[Edit] = (),
    exact: Sequence[Path] = (),
    unplaced: Sequence[Path] = (),
) -> tuple[Json, tuple[Clash, ...]]:
    """Apply the edits where each before is stored, or none, with each clash."""
    drifted = drifted_lists(edits, drift)
    applier = _Applier(scope)
    checked = _Checked(
        root,
        scope,
        drifted,
        frozenset(exact),
        applier,
        frozenset(unplaced),
        _shared_moves(edits, drift),
        tuple(edit for edit in drift if isinstance(edit, Set | Replace)),
    )
    work = copy_json(stored)
    for edit in edits:
        sent = checked.judge(work, edit)
        if sent is not None:
            work = applier.run(root_place(root), work, sent.path.steps, sent)
    if checked.clashes:
        return stored, tuple(checked.clashes)
    return work, ()


def judge_each(
    root: Object,
    edits: Sequence[Edit],
    stored: Json,
    scope: Scope,
    unplaced: Collection[int] = (),
) -> tuple[bool | None, ...]:
    """Whether stored holds each edit, read in order; None where unplaced."""
    applier = _Applier(scope)
    checked = _Checked(root, scope, frozenset(), frozenset(), applier)
    work = copy_json(stored)
    held: list[bool | None] = []
    added: dict[Path, list[Add]] = {}
    for edit in edits:
        if isinstance(edit, Add):
            added.setdefault(edit.path, []).append(edit)
    brought = {
        index: alt
        for index, edit in enumerate(edits)
        if isinstance(edit, Add) and (alt := checked.adds(work, edit)) is not None
    }
    for index, alt in brought.items():
        checked.pending.setdefault(edits[index].path, set()).add(alt)
    keys: dict[Path, set[KeyValue | None]] = {}
    for index, edit in enumerate(edits):
        if index in brought:
            checked.pending[edit.path].discard(brought[index])
        clashes = len(checked.clashes)
        if index in unplaced:
            held.append(None)
        elif checked.standing(work, edit, added, keys):
            held.append(True)
        else:
            sent = checked.judge(work, edit)
            held.append(sent is None and len(checked.clashes) == clashes)
            if sent is not None:
                work = applier.run(root_place(root), work, sent.path.steps, sent)
    return tuple(held)


def longest_run(seq: Sequence[int]) -> set[int]:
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
    first: bool = False

    def same(self, place: Place, a: Json, b: Json) -> bool:
        if same_json(a, b):
            return True
        return self.vco and same_json(
            normalize_at(place, a, self.scope), normalize_at(place, b, self.scope)
        )

    def value(self, place: Place, a: Json, b: Json) -> list[Edit]:
        if a is b or same_json(a, b):
            return []
        if isinstance(place.node, Union):
            chosen_a, chosen_b = variant(place, a), variant(place, b)
            if chosen_a is None or chosen_b is None or chosen_a.node != chosen_b.node:
                return [] if self.same(place, a, b) else [Replace(place.path, a, b)]
            edits = self.within(chosen_a, a, b)
            if self.first or not (self.vco and edits):
                return edits
            if not self.keeps(place, chosen_b, a, edits):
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
        if holds_default(place, present, self.scope):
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
            if self.first and edits:
                return edits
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
            if self.first and edits:
                return edits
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
            if self.first and edits:
                return edits
        return edits

    def in_list(
        self, place: Place, node: List, a: list[Json], b: list[Json]
    ) -> list[Edit]:
        matching = pair_items(place, a, b, self.scope)
        if matching.whole:
            return [] if self.same(place, a, b) else [Replace(place.path, a, b)]
        if self.first and (matching.only_a or matching.only_b):
            return [Replace(place.path, a, b)]
        run = _ListRun(place, list(a), self.scope, list(range(len(a))))
        tracked = isinstance(node.identity, Keyed | ByValue)
        edits: list[Edit] = []
        for i, j in matching.pairs:
            edits.extend(self.paired(run, i, b[j], tracked=tracked))
            if self.first and edits:
                return edits
        for i in reversed(matching.only_a):
            position = run.position(i)
            edits.append(Remove(place.path.child(run.step(position)), a[i]))
            run.pop(position)
        edits.extend(self.placed(run, len(a), b, {j: i for i, j in matching.pairs}))
        return edits

    def paired(self, run: _ListRun, i: int, b: Json, *, tracked: bool) -> list[Edit]:
        a = run.items[i]
        inner = self.value(item_place(run.place, AtStep(i)), a, b)
        if not inner or not tracked or self.first:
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
            else longest_run([paired[j] for j in range(len(b)) if j in paired])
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


def differs(place: Place, a: Json, b: Json, scope: Scope, rules: Rules = "vco") -> bool:
    """Whether diff_at finds any edit, found by stopping at the first."""
    return bool(_Differ(scope, vco=rules == "vco", first=True).value(place, a, b))


def diff(
    root: Object, a: Json, b: Json, scope: Scope, rules: Rules = "vco"
) -> tuple[Edit, ...]:
    return diff_at(root_place(root), a, b, scope, rules)
