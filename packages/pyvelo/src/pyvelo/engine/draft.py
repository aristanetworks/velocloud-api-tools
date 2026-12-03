import contextlib
from collections.abc import Callable, Generator, Mapping
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import cast, final

from pyvelo.engine.diff import (
    Add,
    Edit,
    Locator,
    Move,
    Remove,
    Replace,
    Set,
    diff,
)
from pyvelo.engine.grammar import selector_step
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
from pyvelo.engine.layers import inherits_here, refused_at
from pyvelo.engine.pairing import ListKeys, alt_of, key_of
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path, Step
from pyvelo.engine.places import Layer, Place, entry_place
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import (
    BaseModel,
    Field,
    FieldValueError,
    List,
    Map,
    Object,
    field_json,
    item_json,
)
from pyvelo.engine.views import (
    At,
    ListNode,
    MapNode,
    Unit,
    ViewWriteError,
    Write,
    field_at,
    held,
    list_keys,
    node,
    node_at,
    unit_of,
    value_of,
)
from pyvelo.engine.writing import document, removal


class DraftClosed(RuntimeError):  # noqa: N818 (named for what happened, as the API reads)
    def __init__(self) -> None:
        super().__init__("the edit(...) block this came from has ended")


@dataclass(frozen=True, slots=True)
class UnitKey:
    module: str
    layer: Layer | None


def _field(obj: Object, name: str) -> Field:
    try:
        return obj.field(name)
    except KeyError:
        raise AttributeError(f"{obj.cls.__name__} has no field {name!r}") from None


def _dumped(path: Path, dump: Callable[[object], Json], value: object) -> Json:
    if node_at(value) is not None:
        value = value_of(value)
    try:
        return dump(value)
    except FieldValueError as error:
        found: list[Json] = [
            {"loc": list(loc), "type": kind} for loc, kind in error.errors
        ]
        raise DocumentError(path, "invalid", {"errors": found}) from None


def _copy(found: object) -> object:
    return value_of(found) if node_at(found) is not None else found


def _one_anchor(*given: object) -> None:
    if sum(1 for g in given if g is not None and g is not False) > 1:
        raise TypeError("give at most one of before, after, first or last")


class _Stale(Exception):  # noqa: N818 (internal signal, never raised out of the draft)
    pass


@dataclass(slots=True, eq=False)
class _Anchor:
    """An item or map entry, found by the identity of its object in the copy."""

    parent: "_Anchor | None"
    holder: tuple[FieldStep | EntryStep, ...]
    place: Place
    item: Json
    key: str | int | None
    path: tuple[Step, ...] | None
    depth: int
    hint: int
    version: int


def _moved(path: Path, depth: int, prefix: tuple[Step, ...]) -> Path:
    return Path((*prefix[: min(len(path.steps), depth)], *path.steps[depth:]))


def _rebased(at: At, depth: int, prefix: tuple[Step, ...]) -> At:
    locked = (
        None
        if at.locked is None
        else (_moved(at.locked[0], depth, prefix), at.locked[1])
    )
    return replace(
        at,
        place=replace(at.place, path=_moved(at.place.path, depth, prefix)),
        defaults=tuple((_moved(p, depth, prefix), d) for p, d in at.defaults),
        locked=locked,
    )


def _paired(default: Json, placed: Json, found: dict[int, Json]) -> None:
    if is_dict(default) and is_dict(placed):
        found[id(default)] = placed
        for key, value in default.items():
            if key in placed:
                _paired(value, placed[key], found)
    elif is_list(default) and is_list(placed) and len(default) == len(placed):
        found[id(default)] = placed
        for value, held in zip(default, placed, strict=True):
            _paired(value, held, found)


type _Made = tuple[int | None, tuple[Step, ...]]


def _stale(path: Path) -> DocumentError:
    return DocumentError(path, "no_item", {"stale": True})


@final
class _Unit:
    __slots__ = (
        "copies",
        "draft",
        "locator",
        "made",
        "raw",
        "read",
        "touched",
        "unit",
        "version",
    )

    def __init__(self, draft: "Draft", unit: Unit, raw: Json) -> None:
        self.draft: Draft = draft
        self.unit: Unit = unit
        self.raw: Json = raw
        self.locator: Locator = Locator(unit.root, raw, unit.scope)
        self.touched: bool = False
        self.copies: dict[int, Json] = {}
        self.version: int = 0
        self.read: dict[Path, Value] = {}
        self.made: dict[_Made, tuple[Json, dict[int, Json]]] = {}

    def _open(self) -> None:
        if self.draft.closed:
            raise DraftClosed

    def current(self, at: At) -> At:
        self._open()
        anchor = at.anchor
        if isinstance(anchor, _Anchor):
            try:
                prefix = self.found(anchor)
            except _Stale:
                raise _stale(at.place.path) from None
            if at.place.path.steps[: anchor.depth] != prefix:
                at = _rebased(at, anchor.depth, prefix)
        if at.stored and isinstance(self.json_at(at.place.path), Absent):
            raise _stale(at.place.path)
        if at.defaults and not isinstance(at.default, Absent):
            self.check_defaulted(at)
        return at

    def made_key(self, at: At, path: Path) -> _Made:
        anchor = at.anchor if isinstance(at.anchor, _Anchor) else None
        if anchor is None:
            return None, path.steps
        anchor.item = self.copies.get(id(anchor.item), anchor.item)
        return id(anchor.item), path.steps[anchor.depth :]

    def check_defaulted(self, at: At) -> None:
        made = self.made.get(self.made_key(at, at.defaults[0][0]))
        if made is None:
            return
        found = self.json_at(at.place.path)
        real = made[1].get(id(at.default))
        if isinstance(found, Absent) or (real is not None and found is not real):
            raise _stale(at.place.path)

    def created(self, at: At, path: Path, default: Json | None) -> None:
        anchor = at.anchor if isinstance(at.anchor, _Anchor) else None
        found: dict[int, Json] = {}
        if default is not None:
            _paired(default, cast("Json", self.locator.value_at(path)), found)
        key = self.made_key(at, path)
        self.made[key] = (None if anchor is None else anchor.item, found)

    def found(self, anchor: _Anchor) -> tuple[Step, ...]:
        if anchor.version == self.version:
            if anchor.path is None:
                raise _Stale
            return anchor.path
        anchor.version, anchor.path = self.version, None
        anchor.item = self.copies.get(id(anchor.item), anchor.item)
        if anchor.parent is None:
            base, holder = (), self.locator.value
        else:
            base, holder = self.found(anchor.parent), anchor.parent.item
        for step in anchor.holder:
            key = step.wire if isinstance(step, FieldStep) else str(step.key)
            if not is_dict(holder) or key not in holder:
                raise _Stale
            holder = holder[key]
        anchor.path = (*base, *anchor.holder, self.step(anchor, holder))
        return anchor.path

    def step(self, anchor: _Anchor, holder: Json) -> Step:
        if anchor.key is not None:
            if not is_dict(holder) or holder.get(str(anchor.key)) is not anchor.item:
                raise _Stale
            return EntryStep(anchor.key)
        index = (
            self.locator.position(holder, anchor.item, anchor.hint)
            if is_list(holder)
            else None
        )
        if index is None or not is_list(holder):
            raise _Stale
        anchor.hint = index
        return self.locator.keys(anchor.place, holder).step(holder, index)

    def anchor(self, parent: At, child: At, item: Json, index: int) -> At:
        if not (is_dict(item) or is_list(item)):
            return child
        above = parent.anchor if isinstance(parent.anchor, _Anchor) else None
        holder = parent.place.path.steps[0 if above is None else above.depth :]
        steps = [s for s in holder if isinstance(s, FieldStep | EntryStep)]
        if len(steps) != len(holder):
            return child
        last = child.place.path.steps[-1]
        key = last.key if isinstance(last, EntryStep) else None
        path = child.place.path.steps
        made = _Anchor(
            parent=above,
            holder=tuple(steps),
            place=parent.place,
            item=item,
            key=key,
            path=path,
            depth=len(path),
            hint=index,
            version=self.version,
        )
        return replace(child, anchor=made)

    def index_of(self, items: list[Json], item: Json, hint: int) -> int | None:
        self._open()
        return self.locator.position(items, self.copies.get(id(item), item), hint)

    def json_at(self, path: Path) -> Value:
        self._open()
        found = self.read.get(path, self)
        if found is self:
            found = self.read[path] = self.locator.value_at(path)
        return cast("Value", found)

    def keys(self, place: Place, path: Path) -> ListKeys:
        items = self.json_at(path)
        if is_list(items):
            return self.locator.keys(place, items)
        return ListKeys(place, [], self.unit.scope)

    def working(self) -> Json:
        return self.locator.value

    def change(self, at: At, edit: Edit) -> None:
        if not self.touched:
            copied = copy_json(self.raw, self.copies)
            self.locator = Locator(self.unit.root, copied, self.unit.scope)
            self.touched = True
        self.version += 1
        self.read.clear()
        done: list[Set] = []
        try:
            for path, default in at.defaults:
                if isinstance(self.locator.value_at(path), Absent):
                    made = Set(path, ABSENT, default)
                    self.locator.change(made)
                    done.append(made)
            self.locator.change(edit)
        except BaseException:
            for made in reversed(done):
                self.locator.change(Set(made.path, made.after, ABSENT))
            raise
        for made in done:
            self.created(at, made.path, cast("Json", made.after))
        if isinstance(edit, Set) and isinstance(edit.before, Absent):
            self.created(at, edit.path, None)

    def write(self, at: At, op: Write) -> object:  # noqa: C901, PLR0911, PLR0912 (one branch per write kind)
        self._open()
        args, options = op.args, op.options
        match op.what:
            case "set_attr":
                return self.set_attr(at, cast("str", args[0]), args[1])
            case "delete_attr":
                return self.delete_attr(at, cast("str", args[0]))
            case "append":
                return self.add(at, args[0], None)
            case "insert":
                return self.insert(at, cast("int", args[0]), args[1])
            case "extend":
                return self.extend(at, cast("list[object]", args[0]))
            case "add_item":
                return self.add_item(at, args[0], options)
            case "move_item":
                return self.move_item(at, cast("str | int", args[0]), options)
            case "remove_item" | "delete_at" | "pop":
                return self.remove_item(at, op)
            case "remove_value":
                return self.remove_value(at, args[0])
            case "replace_at":
                return self.replace_at(at, args[0], args[1])
            case "clear" | "clear_entries":
                return self.clear(at)
            case "set_entry":
                return self.set_entry(at, cast("str | int", args[0]), args[1])
            case "delete_entry" | "pop_entry":
                return self.delete_entry(at, op)
            case "update":
                entries = cast("dict[str | int, object]", dict(*args, **options))  # pyright: ignore[reportUnknownArgumentType] (dict() takes what a dict's update takes)
                return self.update(at, entries)
            case "setdefault":
                return self.setdefault(at, cast("str | int", args[0]), *args[1:])
            case "sort" | "reverse":
                raise TypeError(f"{op.what}: order items with items(xs).move(...)")
            case "set_local" | "inherit" | "localize":
                raise ViewWriteError(op.what, at.place.path)

    def guard(self, at: At, place: Place | None) -> None:
        if at.locked is not None:
            raise DocumentError(*at.locked)
        refusal = None if place is None else refused_at(place, at.scope)
        if place is not None and refusal is not None:
            raise DocumentError(place.path, refusal)

    def set_attr(self, at: At, name: str, value: object) -> None:
        obj = cast("Object", at.place.node)
        field = _field(obj, name)
        place = field_at(at, field)
        found = node_at(value)
        if (
            found is not None
            and found.source is self
            and found.place.path == place.path
        ):
            return
        self.guard(at, place)
        if inherits_here(field, at.scope):
            raise ViewWriteError("set_attr", place.path)
        after = _dumped(place.path, lambda v: field_json(obj, field, v), value)
        self.change(at, Set(place.path, self.json_at(place.path), after))

    def delete_attr(self, at: At, name: str) -> None:
        field = _field(cast("Object", at.place.node), name)
        place = field_at(at, field)
        self.guard(at, place)
        if inherits_here(field, at.scope):
            raise ViewWriteError("delete_attr", place.path)
        _ = removal(place, at.scope)
        before = self.json_at(place.path)
        if not isinstance(before, Absent):
            self.change(at, Set(place.path, before, ABSENT))

    def item(self, at: At, value: object) -> Json:
        item = cast("List", at.place.node).item
        return _dumped(at.place.path, lambda v: item_json(item, v), value)

    def refuse_held(
        self, at: At, item: Json, held_by: tuple[list[Json], ListKeys], skip: int = -1
    ) -> None:
        items, index = held_by
        key, alt = key_of(at.place, item, at.scope), alt_of(at.place, item, at.scope)
        for named, by_alt in ((key, False), (alt, True)):
            if named is None:
                continue
            held_at = index.holding(items, named, by_alt=by_alt)
            if any(i != skip for i in held_at):
                raise DocumentError(at.place.path.child(ItemStep(named)), "exists")

    def position(self, at: At, selector: str | int) -> int:
        found = cast("ListNode", node(at)).position(selector)
        if found is None:
            step = (
                AtStep(selector)
                if isinstance(selector, int)
                else selector_step(selector)
            )
            raise DocumentError(at.place.path.child(step), "no_item")
        return found

    def added(self, at: At, index: int, item: Json) -> int:
        items, keys = list_keys(at)
        after = None if index == 0 else keys.step(items, index - 1)
        self.change(at, Add(at.place.path, item, after))
        return index

    def add(self, at: At, value: object, index: int | None) -> int:
        self.guard(at, None)
        item = self.item(at, value)
        self.refuse_held(at, item, list_keys(at))
        return self.added(at, len(list_keys(at)[0]) if index is None else index, item)

    def insert(self, at: At, index: int, value: object) -> int:
        count = len(list_keys(at)[0])
        at_index = max(0, index + count) if index < 0 else min(index, count)
        return self.add(at, value, at_index)

    def extend(self, at: At, values: list[object]) -> None:
        self.guard(at, None)
        made = [self.item(at, value) for value in values]
        batch = (made, ListKeys(at.place, made, at.scope))
        for i, item in enumerate(made):
            self.refuse_held(at, item, list_keys(at))
            self.refuse_held(at, item, batch, skip=i)
        for item in made:
            _ = self.added(at, len(list_keys(at)[0]), item)

    def add_item(self, at: At, value: object, options: Mapping[str, object]) -> int:
        before = cast("str | None", options.get("before"))
        after = cast("str | None", options.get("after"))
        first = options.get("first") is True
        _one_anchor(before, after, first)
        self.guard(at, None)
        item = self.item(at, value)
        self.refuse_held(at, item, list_keys(at))
        if first:
            return self.added(at, 0, item)
        if before is not None:
            return self.added(at, self.position(at, before), item)
        if after is not None:
            return self.added(at, self.position(at, after) + 1, item)
        return self.added(at, len(list_keys(at)[0]), item)

    def move_item(
        self, at: At, selector: str | int, options: Mapping[str, object]
    ) -> None:
        before = cast("str | None", options.get("before"))
        after = cast("str | None", options.get("after"))
        first, last = options.get("first") is True, options.get("last") is True
        _one_anchor(before, after, first, last)
        self.guard(at, None)
        source = self.position(at, selector)
        items, keys = list_keys(at)
        if before is not None:
            behind = self.position(at, before) - 1
        elif after is not None:
            behind = self.position(at, after)
        else:
            behind = -1 if first else len(items) - 1
        if behind in {source, source - 1}:
            return
        path = at.place.path.child(keys.step(items, source))
        self.change(at, Move(path, None if behind < 0 else keys.step(items, behind)))

    def remove_item(self, at: At, op: Write) -> object:
        selector = cast("str | int", op.args[0] if op.args else -1)
        if op.what != "remove_item" and not isinstance(selector, int):
            raise TypeError(f"{op.what} takes a position")
        self.guard(at, None)
        index = self.position(at, selector)
        kept = (
            _copy(cast("ListNode", node(at)).item_at(index))
            if op.what == "pop"
            else None
        )
        items, keys = list_keys(at)
        step = keys.step(items, index)
        self.change(at, Remove(at.place.path.child(step), items[index]))
        return kept

    def remove_value(self, at: At, value: object) -> None:
        self.guard(at, None)
        item = self.item(at, value)
        items = list_keys(at)[0]
        found = next((i for i, held in enumerate(items) if same_json(held, item)), None)
        if found is None:
            raise DocumentError(at.place.path, "no_item")
        _ = self.remove_item(at, Write("delete_at", (found,)))

    def replace_at(self, at: At, index: object, value: object) -> None:
        if not isinstance(index, int):
            raise TypeError("a list item is replaced by its position")
        self.guard(at, None)
        position = self.position(at, index)
        items, keys = list_keys(at)
        path = at.place.path.child(keys.step(items, position))
        found = node_at(value)
        if found is not None and found.source is self and found.place.path == path:
            return
        item = self.item(at, value)
        self.refuse_held(at, item, (items, keys), skip=position)
        self.change(at, Replace(path, items[position], item))

    def clear(self, at: At) -> None:
        self.guard(at, None)
        found, _ = held(at)
        if is_list(found) and found:
            self.change(at, Set(at.place.path, found, []))
        elif is_dict(found) and found:
            self.change(at, Set(at.place.path, found, {}))

    def entry(self, at: At, key: str | int, value: object) -> tuple[Path, Json]:
        node_of = cast("Map", at.place.node)
        path = entry_place(at.place, key).path
        if value is None and node_of.value_nullable:
            return path, None
        return path, _dumped(path, lambda v: item_json(node_of.value, v), value)

    def set_entry(self, at: At, key: str | int, value: object) -> None:
        path = entry_place(at.place, key).path
        found = node_at(value)
        if found is not None and found.source is self and found.place.path == path:
            return
        self.guard(at, None)
        path, after = self.entry(at, key, value)
        self.change(at, Set(path, self.json_at(path), after))

    def delete_entry(self, at: At, op: Write) -> object:
        key = cast("str | int", op.args[0])
        self.guard(at, None)
        entries, _ = held(at)
        if not is_dict(entries) or str(key) not in entries:
            if op.what == "pop_entry" and len(op.args) > 1:
                return op.args[1]
            raise KeyError(key)
        kept = _copy(cast("MapNode", node(at))[key]) if op.what == "pop_entry" else None
        path = entry_place(at.place, key).path
        self.change(at, Set(path, entries[str(key)], ABSENT))
        return kept

    def update(self, at: At, entries: dict[str | int, object]) -> None:
        self.guard(at, None)
        made = [self.entry(at, key, value) for key, value in entries.items()]
        for path, after in made:
            self.change(at, Set(path, self.json_at(path), after))

    def setdefault(self, at: At, key: str | int, *default: object) -> object:
        entries, _ = held(at)
        if not is_dict(entries) or str(key) not in entries:
            self.set_entry(at, key, default[0] if default else None)
        return cast("MapNode", node(at))[key]


@final
class Draft:
    __slots__ = ("_documents", "_edits", "_units", "closed")

    def __init__(self) -> None:
        self.closed: bool = False
        self._units: dict[UnitKey, _Unit] = {}
        self._edits: dict[UnitKey, tuple[Edit, ...]] | None = None
        self._documents: dict[UnitKey, Json] = {}

    def unit[M: BaseModel](
        self, key: UnitKey, cls: type[M], raw: Json, *, profile: Json | None = None
    ) -> M:
        """Register a unit's stored JSON and give its root node."""
        if self.closed:
            raise DraftClosed
        if key in self._units:
            raise ValueError(f"{key} is already in this draft")
        made = unit_of(cls, layer=key.layer, profile=profile)
        if made.scope.module not in {None, key.module}:
            raise ValueError(f"{cls.__name__} is the {made.scope.module} module")
        unit = self._units[key] = _Unit(self, made, raw)
        return cast("M", node(made.at(unit)))

    def _ended(self) -> dict[UnitKey, tuple[Edit, ...]]:
        if self._edits is None:
            raise RuntimeError("a draft's edits are known once its block ends")
        return self._edits

    def edits(self) -> Mapping[UnitKey, tuple[Edit, ...]]:
        return MappingProxyType(self._ended())

    def pins(self) -> Mapping[UnitKey, tuple[Path, ...]]:
        _ = self._ended()
        return MappingProxyType({})

    def as_document(self, key: UnitKey) -> Json:
        edits = self._ended()
        if key not in self._units:
            raise KeyError(key)
        if key not in edits:
            return {}
        if key not in self._documents:
            unit = self._units[key]
            root, scope = unit.unit.root, unit.unit.scope
            self._documents[key] = document(root, edits[key], unit.raw, scope)
        return copy_json(self._documents[key])

    def documents(self) -> Mapping[UnitKey, Json]:
        return MappingProxyType({key: self.as_document(key) for key in self._ended()})

    def end(self, *, keep: bool) -> None:
        """Close the draft; with *keep*, give each touched unit its edits."""
        self.closed = True
        self._edits = {}
        if not keep:
            return
        found: dict[UnitKey, tuple[Edit, ...]] = {}
        for key, unit in self._units.items():
            if unit.touched:
                made = diff(unit.unit.root, unit.raw, unit.working(), unit.unit.scope)
                if made:
                    found[key] = made
        self._edits = found


@contextlib.contextmanager
def edit() -> Generator[Draft]:
    draft = Draft()
    try:
        yield draft
    except BaseException:
        draft.end(keep=False)
        raise
    draft.end(keep=True)


@contextlib.contextmanager
def edit_one[M: BaseModel](
    cls: type[M],
    raw: Json,
    *,
    layer: Layer | None = None,
    profile: Json | None = None,
) -> Generator[tuple[M, Draft]]:
    made = unit_of(cls, layer=layer, profile=profile)
    key = UnitKey(made.scope.module or made.root.cls.__name__, layer)
    with edit() as draft:
        yield draft.unit(key, cls, raw, profile=profile), draft
