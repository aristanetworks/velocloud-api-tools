from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from typing import ClassVar, Literal, Never, Protocol, Self, cast, final, override

from pyvelo.engine.diff import Locator
from pyvelo.engine.grammar import selector_step
from pyvelo.engine.json import ABSENT, Absent, Json, Value, copy_json, is_dict, is_list
from pyvelo.engine.layers import (
    PlaceRefusal,
    counterpart,
    inherits_here,
    is_local,
    is_marker,
    refused_at,
    runs_with,
)
from pyvelo.engine.normalize import default_of
from pyvelo.engine.pairing import ListKeys, alt_of, key_of
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, Path, Step
from pyvelo.engine.places import (
    Layer,
    Place,
    Scope,
    entry_place,
    item_place,
    root_place,
    variant,
)
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import (
    MISSING,
    BaseModel,
    Field,
    List,
    Map,
    Object,
    Owned,
    class_layer,
    is_layered,
    model_of,
    module_of,
    read_field,
    read_item,
    schema_of,
)

type _Profile = Callable[[], Value]
type WriteKind = Literal[
    "set_attr",
    "delete_attr",
    "replace_at",
    "delete_at",
    "append",
    "insert",
    "extend",
    "remove_value",
    "pop",
    "clear",
    "sort",
    "reverse",
    "add_item",
    "move_item",
    "remove_item",
    "set_entry",
    "delete_entry",
    "pop_entry",
    "update",
    "setdefault",
    "clear_entries",
    "set_local",
    "inherit",
    "localize",
    "add_segment",
]


class ViewWriteError(TypeError):
    def __init__(self, what: str, path: Path) -> None:
        super().__init__(
            f"{what} at {path.steps}: a view is read-only; change it inside edit(...)"
        )
        self.path: Path = path


@dataclass(frozen=True, slots=True)
class Write:
    what: WriteKind
    args: tuple[object, ...] = ()
    options: dict[str, object] = field(default_factory=dict[str, object])


class Source(Protocol):
    def json_at(self, path: Path) -> Value: ...

    def keys(self, place: Place, path: Path) -> ListKeys: ...

    def write(self, at: "At", op: Write) -> object: ...

    def current(self, at: "At") -> "At": ...

    def anchor(self, parent: "At", child: "At", item: Json, index: int, /) -> "At": ...

    def index_of(self, items: list[Json], item: Json, hint: int, /) -> int | None: ...


def _always_open() -> None:
    return None


@final
class _Stored:
    __slots__: ClassVar[tuple[str, ...]] = ("_locator", "_open", "_refused", "_scope")

    def __init__(
        self,
        root: Object,
        raw: Json,
        scope: Scope,
        *,
        refused: bool = False,
        is_open: Callable[[], None] = _always_open,
    ) -> None:
        self._locator: Locator = Locator(root, copy_json(raw), scope)
        self._scope: Scope = scope
        self._refused: bool = refused
        self._open: Callable[[], None] = is_open

    def json_at(self, path: Path) -> Value:
        self._open()
        return self._locator.value_at(path)

    def keys(self, place: Place, path: Path) -> ListKeys:
        items = self.json_at(path)
        if is_list(items):
            return self._locator.keys(place, items)
        return ListKeys(place, [], self._scope)

    def write(self, at: "At", op: Write) -> object:
        self._open()
        path = write_path(at, op)
        if op.what == "add_segment":
            raise DocumentError(
                path.child(selector_step(cast("str", op.args[0]))), "no_item"
            )
        if self._refused:
            raise DocumentError(path, "layer", {"layer": "profile"})
        raise ViewWriteError(op.what, path)

    def current(self, at: "At") -> "At":
        self._open()
        return at

    def anchor(self, _parent: "At", child: "At", _item: Json, _index: int, /) -> "At":
        return child

    def index_of(self, items: list[Json], item: Json, hint: int, /) -> int | None:
        return hint if 0 <= hint < len(items) and items[hint] is item else None


def _no_profile() -> Value:
    return ABSENT


@dataclass(frozen=True, slots=True)
class At:
    source: Source
    place: Place
    scope: Scope
    profile: _Profile
    owner: Object | None = None
    holder: _Profile = _no_profile
    default: Value = ABSENT
    defaults: tuple[tuple[Path, Json], ...] = ()
    locked: tuple[Path, PlaceRefusal] | None = None
    anchor: object = None
    stored: bool = False


def held(at: At) -> tuple[Value, bool]:
    """The JSON at a node's place, or its default and True where none is held."""
    found = at.source.json_at(at.place.path)
    if isinstance(found, Absent) and not isinstance(at.default, Absent):
        return at.default, True
    return found, False


def list_keys(at: At) -> tuple[list[Json], ListKeys]:
    """A list node's items and their keys, cached by the source where it holds them."""
    found, defaulted = held(at)
    items = found if is_list(found) else []
    if defaulted:
        return items, ListKeys(at.place, items, at.scope)
    return items, at.source.keys(at.place, at.place.path)


def _key(field: Field, here: Value) -> str:
    return (field.held_key(here) if is_dict(here) else None) or field.wire


def field_at(at: At, field: Field) -> Place:
    """The place of an object node's field, under the key its JSON holds it by."""
    step = FieldStep(_key(field, held(at)[0]))
    return Place(at.place.path.child(step), field.node, field)


def write_path(at: At, op: Write) -> Path:
    """The place a write names."""
    path, node = at.place.path, at.place.node
    match op.what, op.args:
        case "set_attr" | "delete_attr", (str() as name, *_):
            if isinstance(node, Object) and name in {f.attr for f in node.fields}:
                return field_at(at, node.field(name)).path
            return path.child(FieldStep(name))
        case "set_entry" | "delete_entry", (str() | int() as key, *_):
            return path.child(EntryStep(key))
        case "replace_at" | "delete_at", (int() as index, *_):
            return path.child(AtStep(index))
        case _:
            return path


def _node(here: At, chosen: Place) -> "Node | None":
    match chosen.node:
        case Object():
            return ObjectNode(replace(here, place=chosen, owner=None))
        case List():
            return ListNode(replace(here, place=chosen, owner=None))
        case Map():
            return MapNode(replace(here, place=chosen, owner=None))
        case _:
            return None


def _absent(here: At, field: Field, owner: Object) -> object:
    default = default_of(field, here.scope)
    if isinstance(default, dict | list):
        made = (*here.defaults, (here.place.path, default))
        return _read(replace(here, default=default, defaults=made), default)
    if isinstance(default, Absent):
        return None if field.nullable else MISSING
    return None if default is None else read_field(owner, field, default)


def _read(here: At, value: Value) -> object:
    field, owner = here.place.field, here.owner
    if isinstance(value, Absent) and field is not None and owner is not None:
        return _absent(here, field, owner)
    if value is None or isinstance(value, Absent):
        return None
    chosen = variant(here.place, value)
    if chosen is None:
        return None
    node = _node(replace(here, stored=isinstance(here.default, Absent)), chosen)
    if node is not None:
        return node
    if field is not None and owner is not None:
        return read_field(owner, field, value)
    return read_item(chosen.node, value)


class Node:
    __slots__: ClassVar[tuple[str, ...]] = ("_made",)
    _made: At  # pyright: ignore[reportUninitializedInstanceVariable] (set through object.__setattr__)

    def __init__(self, at: At) -> None:
        object.__setattr__(self, "_made", at)

    @property
    def _at(self) -> At:
        made = self._made
        found = made.source.current(made)
        if found is not made:
            object.__setattr__(self, "_made", found)
        return found

    def _held(self) -> tuple[Value, bool]:
        return held(self._at)

    def _json(self) -> Value:
        return self._held()[0]

    def _below(self, step: Step, edge: Callable[[], Json] | None = None) -> _Profile:
        if self._at.scope.layer != "edge":
            return _no_profile
        above, place, scope = self._at.profile, self._at.place, self._at.scope
        last: list[tuple[Value, object, Value]] = []

        def found() -> Value:
            parent = above()
            item = None if edge is None else edge()
            named = (
                None
                if item is None
                else (key_of(place, item, scope), alt_of(place, item, scope))
            )
            if not last or last[0][0] is not parent or last[0][1] != named:
                last[:] = [
                    (parent, named, counterpart(place, parent, step, item, scope))
                ]
            return last[0][2]

        return found

    def _child(
        self,
        place: Place,
        value: Json,
        profile: _Profile,
        *,
        defaulted: bool,
        index: int = -1,
    ) -> object:
        here = self._at
        default = value if defaulted else ABSENT
        at = replace(here, place=place, profile=profile, owner=None, default=default)
        if not defaulted:
            at = here.source.anchor(here, at, value, index)
        return _read(at, value)

    def _copy(self) -> object:
        raise NotImplementedError

    def _write(self, what: WriteKind, *args: object, **options: object) -> object:
        return self._at.source.write(self._at, Write(what, args, options))

    @override
    def __setattr__(self, name: str, value: object) -> None:
        _ = self._write("set_attr", name, value)

    @override
    def __delattr__(self, name: str) -> None:
        _ = self._write("delete_attr", name)

    @override
    def __repr__(self) -> str:
        return f"<{type(self).__name__} at {self._made.place.path.steps}>"


def _copied(value: object) -> object:
    return value._copy() if isinstance(value, Node) else value  # pyright: ignore[reportPrivateUsage] (the node's own reader)


def _locked(place: Place, scope: Scope) -> tuple[Path, PlaceRefusal] | None:
    refusal = refused_at(place, scope)
    return None if refusal is None else (place.path, refusal)


def _now(made: list[At], first: Json) -> Json:
    if not made:
        return first
    found, _ = held(made[0].source.current(made[0]))
    return first if isinstance(found, Absent) else found


class ObjectNode(Node):
    __slots__: ClassVar[tuple[str, ...]] = ()

    def _object(self) -> Object:
        return cast("Object", self._at.place.node)

    def _field(self, attr: str) -> Field | None:
        try:
            found = self._object().field(attr)
        except KeyError:
            return None
        return None if is_marker(found) else found

    def __getattr__(self, attr: str) -> object:
        if attr.startswith("__"):
            raise AttributeError(attr)
        obj = self._object()
        field = self._field(attr)
        if field is None:
            name = obj.cls.__name__
            if hasattr(obj.cls, attr):
                raise AttributeError(f"{name}.{attr}: call it on value_of(node)")
            raise AttributeError(f"{name} has no field {attr!r}")
        here, defaulted = self._held()
        key = _key(field, here)
        value = here[key] if is_dict(here) and key in here else ABSENT
        place = Place(self._at.place.path.child(FieldStep(key)), field.node, field)
        profile = self._below(FieldStep(field.wire))
        default = value if defaulted else ABSENT
        locked = self._at.locked or _locked(place, self._at.scope)
        at = replace(
            self._at,
            place=place,
            profile=profile,
            owner=obj,
            holder=self._at.profile,
            default=default,
            locked=locked,
            stored=False,
        )
        if inherits_here(field, self._at.scope):
            return OwnedNode(at)
        return _read(at, value)

    @override
    def _copy(self) -> object:
        held = self._json()
        json: Json = copy_json(held) if is_dict(held) else {}
        return model_of(self._object(), json, self._at.scope.layer)


class ListNode(Node):
    __slots__: ClassVar[tuple[str, ...]] = ()

    def _items(self) -> list[Json]:
        found = self._json()
        return found if is_list(found) else []

    def _keys(self) -> ListKeys:
        return list_keys(self._at)[1]

    def item_at(self, index: int) -> object:
        held, defaulted = self._held()
        items = held if is_list(held) else []
        step = self._keys().step(items, index)
        place = item_place(self._at.place, step)
        made: list[At] = []
        first = items[index]
        profile = self._below(step, lambda: _now(made, first))
        found = self._child(place, first, profile, defaulted=defaulted, index=index)
        if isinstance(found, Node):
            made.append(found._made)  # pyright: ignore[reportPrivateUsage] (its anchored place)
        return found

    def position(self, selector: str | int) -> int | None:
        items = self._items()
        if isinstance(selector, int):
            index = selector + len(items) if selector < 0 else selector
            return index if 0 <= index < len(items) else None
        found = self._keys().selection(items, selector).positions
        if len(found) > 1:
            where = self._at.place.path.child(selector_step(selector))
            raise DocumentError(where, "several_items", {"positions": list(found)})
        return found[0] if found else None

    def select_item(self, selector: str | int) -> object:
        index = self.position(selector)
        if index is None:
            step = (
                AtStep(selector)
                if isinstance(selector, int)
                else selector_step(selector)
            )
            raise DocumentError(self._at.place.path.child(step), "no_item")
        return self.item_at(index)

    def add_item(self, item: object, **options: object) -> object:
        return self.item_at(cast("int", self._write("add_item", item, **options)))

    def move_item(self, selector: str | int, **options: object) -> None:
        _ = self._write("move_item", selector, **options)

    def _segment(self, name: str) -> object:
        if self._at.scope.layer == "edge" and self.position(name) is None:
            _ = self._write("add_segment", name)
        return self.select_item(name)

    def remove_item(self, selector: str | int) -> None:
        _ = self._write("remove_item", selector)

    @override
    def _copy(self) -> object:
        return [_copied(item) for item in self]

    def __len__(self) -> int:
        return len(self._items())

    def __iter__(self) -> Iterator[object]:
        found, defaulted = self._held()
        held = list(found) if is_list(found) else []
        if defaulted:
            return (self.item_at(index) for index in range(len(held)))
        return self._following(held)

    def _following(self, held: list[Json]) -> Iterator[object]:
        hint = 0
        for at, item in enumerate(held):
            if not (is_dict(item) or is_list(item)):
                place = item_place(self._at.place, AtStep(at))
                yield self._child(place, item, _no_profile, defaulted=False)
                continue
            index = self._at.source.index_of(self._items(), item, hint)
            if index is not None:
                hint = index + 1
                yield self.item_at(index)

    def __getitem__(self, index: int | slice | str) -> object:
        if isinstance(index, str):
            raise TypeError(
                "a list is indexed by position; select by name in items(...)"
            )
        if isinstance(index, slice):
            return [self.item_at(i) for i in range(len(self._items()))[index]]
        found = self.position(index)
        if found is None:
            raise IndexError(index)
        return self.item_at(found)

    def __setitem__(self, *args: object) -> None:
        _ = self._write("replace_at", *args)

    def __delitem__(self, index: int | slice) -> None:
        _ = self._write("delete_at", index)

    def __iadd__(self, values: object) -> Self:
        _ = self._write("extend", values)
        return self

    def append(self, value: object) -> None:
        _ = self._write("append", value)

    def insert(self, index: int, value: object) -> None:
        _ = self._write("insert", index, value)

    def extend(self, values: object) -> None:
        _ = self._write("extend", values)

    def remove(self, value: object) -> None:
        _ = self._write("remove_value", value)

    def pop(self, *args: object) -> object:
        return self._write("pop", *args)

    def clear(self) -> None:
        _ = self._write("clear")

    def sort(self, **options: object) -> None:
        _ = self._write("sort", **options)

    def reverse(self) -> None:
        _ = self._write("reverse")


class MapNode(Node):
    __slots__: ClassVar[tuple[str, ...]] = ()

    def _entries(self) -> dict[str, Json]:
        found = self._json()
        return found if is_dict(found) else {}

    def _entry(self, key: str | int) -> object:
        entries, defaulted = self._held()
        if not is_dict(entries) or str(key) not in entries:
            raise KeyError(key)
        place = entry_place(self._at.place, key)
        profile = self._below(EntryStep(key))
        return self._child(place, entries[str(key)], profile, defaulted=defaulted)

    @override
    def _copy(self) -> object:
        return {key: _copied(self._entry(key)) for key in self._entries()}

    def __getitem__(self, key: str | int) -> object:
        return self._entry(key)

    def get(self, key: str | int, default: object = None) -> object:
        return self._entry(key) if str(key) in self._entries() else default

    def __len__(self) -> int:
        return len(self._entries())

    def __iter__(self) -> Iterator[str]:
        return iter(list(self._entries()))

    def __contains__(self, key: object) -> bool:
        return str(key) in self._entries()

    def keys(self) -> list[str]:
        return list(self._entries())

    def values(self) -> list[object]:
        return [self._entry(key) for key in self._entries()]

    def items(self) -> list[tuple[str, object]]:
        return [(key, self._entry(key)) for key in self._entries()]

    def __setitem__(self, key: str | int, value: object) -> None:
        _ = self._write("set_entry", key, value)

    def __delitem__(self, key: str | int) -> None:
        _ = self._write("delete_entry", key)

    def pop(self, *args: object) -> object:
        return self._write("pop_entry", *args)

    def update(self, *args: object, **entries: object) -> None:
        _ = self._write("update", *args, **entries)

    def setdefault(self, *args: object) -> object:
        return self._write("setdefault", *args)

    def clear(self) -> None:
        _ = self._write("clear_entries")


class OwnedNode(Node):
    __slots__: ClassVar[tuple[str, ...]] = ()

    def _owner(self) -> Object:
        return cast("Object", self._at.owner)

    def _field_of(self) -> Field:
        return cast("Field", self._at.place.field)

    def _here(self, value: Value) -> object:
        return _read(replace(self._at, profile=_no_profile), value)

    @property
    def is_local(self) -> bool:
        return is_local(self._field_of(), self._json())

    @property
    def local(self) -> object:
        return self._here(self._json()) if self.is_local else MISSING

    @property
    def stored(self) -> object:
        held = self._json()
        return MISSING if isinstance(held, Absent) else self._here(held)

    def _effective(self) -> object:
        field = self._field_of()
        runs = runs_with(field, self._json(), self._at.profile(), self._at.scope)
        if isinstance(runs, Absent) or runs is None:
            return None
        return read_field(self._owner(), field, runs)

    @override
    def _copy(self) -> Never:
        raise TypeError("an owned place is copied by effective_of(...)")

    def set_local(self, value: object) -> None:
        _ = self._write("set_local", value)

    def inherit(self) -> None:
        _ = self._write("inherit")

    def localize(self) -> object:
        _ = self._write("localize")
        return self.local

    def __bool__(self) -> bool:
        raise TypeError(
            "an owned place is not a condition: read is_local or effective_of"
        )


@final
class Items[T]:
    __slots__: ClassVar[tuple[str, ...]] = ("_list",)

    def __init__(self, xs: ListNode) -> None:
        self._list: ListNode = xs

    def __getitem__(self, selector: str | int) -> T:
        return cast("T", self._list.select_item(selector))

    def get(self, selector: str | int) -> T | None:
        index = self._list.position(selector)
        return None if index is None else cast("T", self._list.item_at(index))

    def __len__(self) -> int:
        return len(self._list)

    def __iter__(self) -> Iterator[T]:
        return cast("Iterator[T]", iter(self._list))

    def __contains__(self, selector: object) -> bool:
        if not isinstance(selector, str | int):
            return False
        return self._list.position(selector) is not None

    def add(
        self,
        item: T,
        *,
        before: str | None = None,
        after: str | None = None,
        first: bool = False,
    ) -> T:
        added = self._list.add_item(item, before=before, after=after, first=first)
        return cast("T", added)

    def move(
        self,
        selector: str | int,
        *,
        before: str | None = None,
        after: str | None = None,
        first: bool = False,
        last: bool = False,
    ) -> None:
        self._list.move_item(
            selector, before=before, after=after, first=first, last=last
        )

    def __delitem__(self, selector: str | int) -> None:
        self._list.remove_item(selector)


def items[T](xs: list[T]) -> Items[T]:
    if not isinstance(xs, ListNode):
        raise TypeError(f"items() takes a list node, not {type(xs).__name__}")
    return Items[T](xs)


class _Segmented[S](Protocol):
    @property
    def segments(self) -> Sequence[S]: ...


def segment_entry[S](module: _Segmented[S], name: str) -> S:
    """The segment entry called *name* of a module node; an edge draft adds one."""
    listed = module.segments
    if not isinstance(listed, ListNode):
        raise TypeError(
            f"segment_entry() takes a module node, not {type(module).__name__}"
        )
    return cast("S", listed._segment(name))  # pyright: ignore[reportPrivateUsage] (only segment_entry may add a segment)


def node(at: At) -> object:
    """The node over a container place."""
    found = _node(at, at.place)
    if found is None:
        raise TypeError(f"no node over a {type(at.place.node).__name__}")
    return found


def node_at(value: object) -> At | None:
    """The place a node stands at, or None for anything else."""
    return value._at if isinstance(value, Node) else None  # pyright: ignore[reportPrivateUsage] (the node's own state)


@dataclass(frozen=True, slots=True)
class Unit:
    root: Object
    scope: Scope
    profile: _Profile

    def at(self, source: Source) -> At:
        return At(source, root_place(self.root), self.scope, self.profile)


def unit_of(cls: type[BaseModel], *, layer: Layer | None, profile: Json | None) -> Unit:
    """The schema, scope and profile of a unit read as *cls* on *layer*."""
    if is_layered(cls):
        named = class_layer(cls)
        if layer is None or named not in {None, layer}:
            raise ValueError(f"{cls.__name__} needs the layer it is read on")
    if profile is not None and layer != "edge":
        raise ValueError("a profile is read only under an edge view")
    root = schema_of(cls)
    copied: Value = ABSENT if profile is None else copy_json(profile)
    return Unit(root, Scope(layer, module_of(root)), lambda: copied)


def view[M: BaseModel](
    cls: type[M],
    raw: Json,
    *,
    layer: Layer | None = None,
    profile: Json | None = None,
) -> M:
    """A read-only node over a unit's stored JSON, typed as *cls*."""
    unit = unit_of(cls, layer=layer, profile=profile)
    return cast("M", node(unit.at(_Stored(unit.root, raw, unit.scope))))


def profile_view[M: BaseModel](
    cls: type[M], raw: Json, is_open: Callable[[], None]
) -> M:
    """A profile unit's node in an edge draft: any write raises ``layer``."""
    unit = unit_of(cls, layer="profile", profile=None)
    source = _Stored(unit.root, raw, unit.scope, refused=True, is_open=is_open)
    return cast("M", node(unit.at(source)))


def effective_of[T](o: Owned[T]) -> T:
    """The value an owned place on an edge runs with: a copy."""
    if not isinstance(o, OwnedNode):
        raise TypeError(f"effective_of() takes an owned place, not {type(o).__name__}")
    return cast("T", o._effective())  # pyright: ignore[reportPrivateUsage] (the node's own reader)


def value_of[M](node: M) -> M:
    """A model of the node's JSON as it is now: a copy."""
    if not isinstance(node, Node):
        raise TypeError(f"value_of() takes a node, not {type(node).__name__}")
    return cast("M", _copied(node))
