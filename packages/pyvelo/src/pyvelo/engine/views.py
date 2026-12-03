import functools
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from typing import ClassVar, Never, Protocol, Self, cast, final, override

from pyvelo.engine.diff import Locator
from pyvelo.engine.grammar import selector_step
from pyvelo.engine.json import ABSENT, Absent, Json, Value, copy_json, is_dict, is_list
from pyvelo.engine.layers import counterpart, inherits_here, is_local, runs_with
from pyvelo.engine.normalize import default_of
from pyvelo.engine.pairing import ListKeys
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


class ViewWriteError(TypeError):
    def __init__(self, what: str, path: Path) -> None:
        super().__init__(
            f"{what} at {path.steps}: a view is read-only; change it inside edit(...)"
        )
        self.path: Path = path


@dataclass(frozen=True, slots=True)
class Write:
    what: str
    args: tuple[object, ...] = ()
    options: dict[str, object] = field(default_factory=dict[str, object])


class _Source(Protocol):
    def json_at(self, path: Path) -> Value: ...

    def keys(self, place: Place, path: Path) -> ListKeys: ...

    def write(self, at: "_Here", op: Write) -> object: ...


@final
class _Stored:
    __slots__: ClassVar[tuple[str, ...]] = ("_locator", "_scope")

    def __init__(self, root: Object, raw: Json, scope: Scope) -> None:
        self._locator: Locator = Locator(root, copy_json(raw), scope)
        self._scope: Scope = scope

    def json_at(self, path: Path) -> Value:
        return self._locator.value_at(path)

    def keys(self, place: Place, path: Path) -> ListKeys:
        items = self.json_at(path)
        if is_list(items):
            return self._locator.keys(place, items)
        return ListKeys(place, [], self._scope)

    def write(self, at: "_Here", op: Write) -> object:
        raise ViewWriteError(op.what, at.place.path)


def _no_profile() -> Value:
    return ABSENT


@dataclass(frozen=True, slots=True)
class _Here:
    source: _Source
    place: Place
    scope: Scope
    profile: _Profile
    owner: Object | None = None
    default: Value = ABSENT


def _node(here: _Here, chosen: Place) -> "Node | None":
    match chosen.node:
        case Object():
            return ObjectNode(replace(here, place=chosen, owner=None))
        case List():
            return ListNode(replace(here, place=chosen, owner=None))
        case Map():
            return MapNode(replace(here, place=chosen, owner=None))
        case _:
            return None


def _absent(here: _Here, field: Field, owner: Object) -> object:
    default = default_of(field, here.scope)
    if isinstance(default, dict | list):
        return _read(replace(here, default=default), default)
    if isinstance(default, Absent):
        return None if field.nullable else MISSING
    return None if default is None else read_field(owner, field, default)


def _read(here: _Here, value: Value) -> object:
    field, owner = here.place.field, here.owner
    if isinstance(value, Absent) and field is not None and owner is not None:
        return _absent(here, field, owner)
    if value is None or isinstance(value, Absent):
        return None
    chosen = variant(here.place, value)
    if chosen is None:
        return None
    node = _node(here, chosen)
    if node is not None:
        return node
    if field is not None and owner is not None:
        return read_field(owner, field, value)
    return read_item(chosen.node, value)


class Node:
    __slots__: ClassVar[tuple[str, ...]] = ("_at",)
    _at: _Here  # pyright: ignore[reportUninitializedInstanceVariable] (set through object.__setattr__)

    def __init__(self, at: _Here) -> None:
        object.__setattr__(self, "_at", at)

    def _held(self) -> tuple[Value, bool]:
        held = self._at.source.json_at(self._at.place.path)
        if isinstance(held, Absent) and not isinstance(self._at.default, Absent):
            return self._at.default, True
        return held, False

    def _json(self) -> Value:
        return self._held()[0]

    def _below(self, step: Step, edge: Json | None) -> _Profile:
        if self._at.scope.layer != "edge":
            return _no_profile
        above, place, scope = self._at.profile, self._at.place, self._at.scope
        return functools.cache(lambda: counterpart(place, above(), step, edge, scope))

    def _child(
        self, place: Place, value: Value, profile: _Profile, *, defaulted: bool
    ) -> object:
        default = value if defaulted else ABSENT
        at = replace(
            self._at, place=place, profile=profile, owner=None, default=default
        )
        return _read(at, value)

    def _copy(self) -> object:
        raise NotImplementedError

    def _write(self, what: str, *args: object, **options: object) -> object:
        return self._at.source.write(self._at, Write(what, args, options))

    @override
    def __setattr__(self, name: str, value: object) -> None:
        _ = self._write("set", name, value)

    @override
    def __delattr__(self, name: str) -> None:
        _ = self._write("delete", name)

    @override
    def __repr__(self) -> str:
        return f"<{type(self).__name__} at {self._at.place.path.steps}>"


def _copied(value: object) -> object:
    return value._copy() if isinstance(value, Node) else value  # pyright: ignore[reportPrivateUsage] (the node's own reader)


def _has_segments(obj: Object) -> bool:
    return obj.by_key("segments") is not None and callable(
        getattr(obj.cls, "segment", None)
    )


class ObjectNode(Node):
    __slots__: ClassVar[tuple[str, ...]] = ()

    def _object(self) -> Object:
        return cast("Object", self._at.place.node)

    def _field(self, attr: str) -> Field | None:
        try:
            return self._object().field(attr)
        except KeyError:
            return None

    def __getattr__(self, attr: str) -> object:
        if attr.startswith("__"):
            raise AttributeError(attr)
        obj = self._object()
        field = self._field(attr)
        if field is None:
            if attr == "segment" and _has_segments(obj):
                return self._segment
            name = obj.cls.__name__
            if hasattr(obj.cls, attr):
                raise AttributeError(f"{name}.{attr}: call it on value_of(node)")
            raise AttributeError(f"{name} has no field {attr!r}")
        here, defaulted = self._held()
        key = (field.held_key(here) if is_dict(here) else None) or field.wire
        value = here[key] if is_dict(here) and key in here else ABSENT
        step = FieldStep(key)
        place = Place(self._at.place.path.child(step), field.node, field)
        profile = self._below(FieldStep(field.wire), None)
        default = value if defaulted else ABSENT
        at = replace(self._at, place=place, profile=profile, owner=obj, default=default)
        if inherits_here(field, self._at.scope):
            return OwnedNode(at)
        return _read(at, value)

    def _segment(self, name: str) -> object:
        return cast("ListNode", self.__getattr__("segments")).select_item(name)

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
        items, defaulted = self._held()
        if defaulted and is_list(items):
            return ListKeys(self._at.place, items, self._at.scope)
        return self._at.source.keys(self._at.place, self._at.place.path)

    def item_at(self, index: int) -> object:
        held, defaulted = self._held()
        items = held if is_list(held) else []
        step = self._keys().step(items, index)
        place = item_place(self._at.place, step)
        profile = self._below(step, items[index])
        return self._child(place, items[index], profile, defaulted=defaulted)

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
        return self._write("add", item, **options)

    def move_item(self, selector: str | int, **options: object) -> None:
        _ = self._write("move", selector, **options)

    def remove_item(self, selector: str | int) -> None:
        _ = self._write("remove", selector)

    @override
    def _copy(self) -> object:
        return [_copied(item) for item in self]

    def __len__(self) -> int:
        return len(self._items())

    def __iter__(self) -> Iterator[object]:
        return (self.item_at(index) for index in range(len(self._items())))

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
        _ = self._write("replace", *args)

    def __delitem__(self, index: int | slice) -> None:
        _ = self._write("delete", index)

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
        profile = self._below(EntryStep(key), None)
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
        _ = self._write("clear")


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
        return self._write("localize")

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


def view[M: BaseModel](
    cls: type[M],
    raw: Json,
    *,
    layer: Layer | None = None,
    profile: Json | None = None,
) -> M:
    """A read-only node over a unit's stored JSON, typed as *cls*."""
    if is_layered(cls):
        named = class_layer(cls)
        if layer is None or named not in {None, layer}:
            raise ValueError(f"{cls.__name__} needs the layer it is read on")
    if profile is not None and layer != "edge":
        raise ValueError("a profile is read only under an edge view")
    root = schema_of(cls)
    scope = Scope(layer, module_of(root))
    held: Value = ABSENT if profile is None else copy_json(profile)
    return cast(
        "M",
        _root(_Here(_Stored(root, raw, scope), root_place(root), scope, lambda: held)),
    )


def _root(at: _Here) -> object:
    return ObjectNode(at)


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
