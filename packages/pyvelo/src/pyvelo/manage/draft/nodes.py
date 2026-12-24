"""The one copy of the data a draft's handles edit.

Section: one model's settings; a section that can be off holds nothing while off.
Items: a list or map of sections, or of further items, in order.
Node: a section or items; a handle holds one, so it follows a rename.
Unread: a setting the engine cannot read; it is neither shown nor edited.
"""

import functools
import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import (
    Annotated,
    Final,
    Literal,
    TypeIs,
    cast,
    get_args,
    get_origin,
    override,
)

from pydantic import BaseModel, TypeAdapter, ValidationError

from pyvelo.core.narrowing import is_dict
from pyvelo.manage.flatten import (
    FieldPath,
    is_model,
    item_type,
    render_path,
    shape_of,
)
from pyvelo.manage.load import validation_problems
from pyvelo.manage.model.common import names_of
from pyvelo.manage.model.profile import FirewallRule
from pyvelo.manage.ownership import Granular, KeyedMap, Ordered

LIFTED: Final[Mapping[type[BaseModel], str]] = {FirewallRule: "match"}
"""A field whose own settings a handle has on the model that holds it."""

type Node = Section | Items
type Settings = Mapping[str, object | Settings]
"""A new item's values by setting; None where the caller gave none."""
type Place = Literal["first", "last", "before", "after"]


class DraftError(ValueError):
    """An edit the draft refuses, on the line that wrote it."""


@dataclass(frozen=True)
class _ItemsKind:
    item: object
    """What each item is annotated as."""
    key: object = None
    """What a map's keys are annotated as."""
    name: str | None = None
    """The field that names an item of a named list."""


type _Kind = type[BaseModel] | _ItemsKind | None
"""What an annotation holds: a section's model, items, or a plain value."""


@functools.cache
def _kind_of(model: type[BaseModel], name: str) -> _Kind:
    info = model.model_fields[name]
    return _annotated_kind(info.annotation, tuple(info.metadata))


def _annotated_kind(annotation: object, metadata: tuple[object, ...] = ()) -> _Kind:
    core, shape = shape_of(annotation, metadata)
    match shape:
        case Granular() if is_model(core):
            return core
        case KeyedMap():
            kind = _ItemsKind(item_type(core), key=get_args(core)[0])
        case Ordered(key=key):
            kind = _ItemsKind(item_type(core), name=key)
        case _ if get_origin(core) is tuple:
            kind = _ItemsKind(item_type(core))
        case _:
            return None
    return None if _annotated_kind(kind.item) is None else kind


def setting_text(model: type[BaseModel], path: FieldPath) -> str:
    """*path* in *model* as code writes it: bgp.neighbors["192.0.2.1"].remote_as."""
    return _walked(model, path)[0]


def _walked(model: type[BaseModel], path: FieldPath) -> tuple[str, _Kind]:
    """*path* in *model* as code writes it, and what it holds."""
    text = ""
    kind: _Kind = model
    for name in path:
        if isinstance(kind, _ItemsKind):
            text += f"[{json.dumps(name, ensure_ascii=False)}]"
            kind = _annotated_kind(kind.item)
        else:
            text += f".{name}" if text else name
            known = kind is not None and name in kind.model_fields
            kind = _kind_of(kind, name) if kind is not None and known else None
    return text, kind


def is_named_list(model: type[BaseModel], path: FieldPath) -> bool:
    """Whether *path* in *model* is a list of items with names, such as rules."""
    kind = _walked(model, path)[1]
    return isinstance(kind, _ItemsKind) and kind.name is not None


def _is_settings(value: object) -> TypeIs[Settings]:
    return isinstance(value, Mapping)


def _is_listed(value: object) -> TypeIs[tuple[BaseModel, ...]]:
    return type(value) is tuple and all(isinstance(item, BaseModel) for item in value)


def _checked(annotation: object, value: object, where: str) -> object:
    try:
        return _adapter(annotation).validate_python(value)
    except ValidationError as error:
        raise _refusal(where, error) from None


def _refusal(where: str, error: ValidationError) -> DraftError:
    problems = validation_problems(error, None)
    return DraftError(f"{where}: {'; '.join(str(problem) for problem in problems)}")


@functools.cache
def _adapter(annotation: object) -> TypeAdapter[object]:
    # An annotation read from a model at run time has no static type.
    return TypeAdapter(cast("type[object]", annotation))


@functools.cache
def _field_type(model: type[BaseModel], name: str) -> object:
    info = model.model_fields[name]
    if not info.metadata:
        return info.annotation
    return Annotated[info.annotation, *info.metadata]


@dataclass(eq=False)
class _Node:
    parent: Node | None
    name: str
    """The field, key or item name it lies under; an object's own name at the top."""
    starts_on: bool = True
    """Whether it is on until told otherwise: not where the model has None."""
    removed: bool = field(default=False, init=False)
    on: bool = field(default=False, init=False)
    """Whether it is stated at all; what is off is None in the model."""
    unread: dict[str, str] = field(default_factory=dict[str, str], init=False)
    """What lies directly under it and could not be read, by name, with why."""
    lost: str | None = field(default=None, init=False)
    """Why the whole object can no longer be read; None while it can."""
    attached: bool = field(default=True, init=False)
    """Whether it is in what it lies under; not while it is being added."""

    def __post_init__(self) -> None:
        """Start on or off."""
        self.start()

    def start(self) -> None:
        """Be on or off as it is until told otherwise."""
        self.on = self.starts_on

    def turn_on(self) -> None:
        """Turn it on, and what it lies under."""
        self.on = True
        if self.parent is not None and self.attached:
            self.parent.turn_on()

    def lose(self, reason: str | None) -> None:
        """Note why it can no longer be read, or None when it can."""
        self.lost = reason

    @property
    def path(self) -> FieldPath:
        """Where it lies in its object."""
        return () if self.parent is None else (*self.parent.path, self.name)

    @property
    def where(self) -> str:
        """Where it lies, as an error names it: the object, then the path."""
        if self.parent is None:
            return self.name
        top = self.parent
        while top.parent is not None:
            top = top.parent
        return f"{top.name}: {render_path(self.path)}"

    def where_of(self, name: str) -> str:
        """Where the setting or item *name* of it lies."""
        return f"{self.where}.{name}" if self.parent else f"{self.where}: {name}"

    def check_held(self) -> None:
        """Refuse an edit or a read of what was removed or could not be read."""
        if self.removed:
            raise DraftError(f"{self.where} was removed from the draft")
        if self.lost is not None:
            raise DraftError(f"{self.where} cannot be read: {self.lost}")
        if self.parent is not None:
            self.parent.check_read(self.name)
            self.parent.check_held()

    def check_read(self, name: str) -> None:
        """Refuse an edit or a read of *name* under it when it could not be read."""
        if (reason := self.unread.get(name)) is not None:
            raise DraftError(
                f"{self.where_of(name)} cannot be read, so it cannot be edited:"
                f" {reason}"
            )


@dataclass(eq=False)
class Section(_Node):
    """One model's settings."""

    model: type[BaseModel] = field(kw_only=True)
    values: dict[str, object] = field(default_factory=dict[str, object], init=False)
    """The plain values stated; a setting without one has its default."""
    nodes: dict[str, Node] = field(default_factory=dict[str, "Node"], init=False)
    implied: bool = field(default=False, init=False)
    """Whether the draft added it to edit through, so that blank it is left out."""
    pinned: bool = field(default=False, init=False)
    """Whether a handle to it stays good when the VCO no longer states it."""
    known: frozenset[str] = field(default=frozenset(), init=False)
    """What its model refuses only because of what could not be read."""

    def __post_init__(self) -> None:
        """Give every nested section and list a node, so that it can be edited."""
        super().__post_init__()
        for name, info in self.model.model_fields.items():
            kind = _kind_of(self.model, name)
            if kind is not None:
                on = info.default is not None
                self.nodes[name] = _new_node(self, name, kind, starts_on=on)

    def fill(self, value: object) -> None:
        """Hold the settings of *value*, a model, in place of what it held."""
        if not isinstance(value, BaseModel):
            raise TypeError(f"{self.where} is a {self.model.__name__}, not {value!r}")
        self.lose(None)
        self.unread.clear()
        self.values.clear()
        self.implied = False
        self.turn_on()
        stated = dict[str, object](value)
        for name, node in self.nodes.items():
            if (held := stated.pop(name, None)) is None:
                node.turn_off()
            else:
                node.fill(held)
        self.values.update(stated)

    def read(self, name: str) -> object:
        """The value of the plain setting *name*, or its default."""
        self.check_held()
        self.check_read(name)
        if not self.on:
            raise DraftError(f"{self.where} is off, so {name} has no value")
        if name in self.values:
            return self.values[name]
        info = self.model.model_fields[name]
        if info.is_required():
            raise DraftError(f"{self.where}: {name} has no value yet")
        default: object = info.get_default(call_default_factory=True)
        return default

    def write(self, name: str, value: object) -> None:
        """Set the plain setting *name*, turning its section on."""
        self.check_held()
        self.check_read(name)
        checked = _checked(_field_type(self.model, name), value, self.where_of(name))
        if isinstance(self.parent, Items) and self.parent.kind.name == name:
            self.parent.rename(self, str(checked))
        self.values[name] = checked
        self.turn_on()

    def write_all(self, settings: Settings) -> None:
        """Set each of *settings* that has a value, nested ones in their section."""
        for name, value in settings.items():
            if isinstance(node := self.nodes.get(name), Section):
                if not _is_settings(value):
                    raise TypeError(f"{node.where} takes settings, not {value!r}")
                node.write_all(value)
            elif value is not None:
                self.write(name, value)

    def turn_off(self) -> None:
        """Turn it off, dropping its settings."""
        self.check_held()
        self.start()
        self.values.clear()
        for node in self.nodes.values():
            node.turn_off()

    @property
    def blank(self) -> bool:
        """Whether nothing is stated in it."""
        return not self.values and all(node.blank for node in self.nodes.values())

    def plain(self) -> dict[str, object] | None:
        """Its settings, for its model to check; None when off."""
        if not self.on:
            return None
        return {**self.values, **{name: n.plain() for name, n in self.nodes.items()}}

    @property
    def partly_read(self) -> bool:
        """Whether a setting anywhere in it could not be read."""
        unread = bool(self.unread) or self.lost is not None
        return unread or any(n.partly_read for n in self.nodes.values())


@dataclass(eq=False)
class Items(_Node):
    """A list or a map of sections, or of further items."""

    kind: _ItemsKind = field(kw_only=True)
    held: list[Node] = field(default_factory=list["Node"], init=False)
    started: list[Node] | None = field(default=None, init=False)
    """The order before a swap that is not finished: an item then has no place."""

    @override
    def __repr__(self) -> str:
        """Its place and how many it holds."""
        return f"<{self.where}: {len(self.held)}>"

    def fill(self, value: object) -> None:
        """Hold the items of *value*, a map or a list, in place of what it held.

        An item it held already keeps its node, by name or, without one, by position.
        """
        self.unread.clear()
        self.started = None
        self.turn_on()
        pairs: list[tuple[str, object]]
        if is_dict(value):
            pairs = [(str(key), item) for key, item in value.items()]
        elif _is_listed(value):
            named = self.kind.name
            pairs = [("" if named is None else str(dict(i)[named]), i) for i in value]
        else:
            raise TypeError(f"{self.where} holds a map or a list, not {value!r}")
        nameless = self.kind.key is None and self.kind.name is None
        had = {str(at) if nameless else n.name: n for at, n in enumerate(self.held)}
        self.held.clear()
        for at, (name, item) in enumerate(pairs):
            node = had.pop(str(at) if nameless else name, None)
            if node is None:
                node = _new_node(self, name, _annotated_kind(self.kind.item))
            self.held.append(node)
            node.fill(item)
        for node in had.values():
            if isinstance(node, Section) and node.pinned:
                self.held.append(node)
                node.turn_off()
                node.implied = True
            else:
                node.removed = True

    @property
    def names(self) -> tuple[str, ...]:
        """The names of the items, in order."""
        self.check_settled()
        return tuple(node.name for node in self.held)

    def get(self, name: object) -> Node:
        """The item named *name*."""
        self.check_held()
        wanted = str(self._key(name))
        self.check_read(wanted)
        for node in self.started or self.held:
            if node.name == wanted:
                return node
        raise DraftError(
            f"{self.where} has no {wanted!r}; there is: {names_of(self.names)}"
        )

    def at(self, position: int) -> Node:
        """The item at *position*, from 0; negative counts from the end."""
        self.check_held()
        try:
            return self.held[position]
        except IndexError:
            raise DraftError(
                f"{self.where} has {len(self.held)} entries, none at {position}"
            ) from None

    def slot(self, name: object) -> int:
        """The position, from 0, of the item named *name* before any open swap."""
        return (self.started or self.held).index(self.get(name))

    def put(self, position: int, node: Node) -> None:
        """Put *node*, an item, at *position*; the one there then needs a place.

        Swapping two items is two of these, so the list is whole again after the last.
        """
        _ = self.at(position)
        order = self.started or [*self.held]
        if node not in order:
            raise DraftError(
                f"{node.where} is not in this list; {self.where} takes only its own"
                " entries here, and new ones by adding them"
            )
        self.held[position] = node
        self.started = order if any(n not in self.held for n in order) else None

    def position(self, node: Node) -> int:
        """The position of *node*, an item, from 1."""
        self.check_settled()
        return self.held.index(node) + 1

    def move(self, node: Node, position: int) -> None:
        """Put *node*, an item, at *position*, from 1; those between make room."""
        self.check_settled()
        if type(position) is not int or not 1 <= position <= len(self.held):
            raise DraftError(
                f"{node.where}: position {position!r} must be a whole number from 1 to"
                f" {len(self.held)}"
            )
        self.held.remove(node)
        self.held.insert(position - 1, node)

    def check_settled(self) -> None:
        """Refuse a use of the list while a swap leaves an item without a place."""
        self.check_held()
        self._check_placed()

    def _check_placed(self) -> None:
        if self.started is not None:
            items = enumerate(self.started, 1)
            homeless = [n.name or str(at) for at, n in items if n not in self.held]
            raise DraftError(
                f"{self.where}: {names_of(homeless)} has no place after another took"
                " it; swap both in one statement, or put it somewhere"
            )

    def _key(self, name: object) -> object:
        if self.kind.key is None:
            return name
        return _checked(self.kind.key, name, self.where)

    def _free(self, name: str) -> None:
        if name in self.names:
            raise DraftError(f"{self.where} already has {name!r}")

    def rename(self, node: Node, name: str) -> None:
        """Give *node* the name *name*, unless another item has it."""
        if node.name != name:
            if node in self.held:
                self._free(name)
            node.name = name

    def add(
        self,
        name: object,
        settings: Settings,
        place: Place = "last",
        other: str | None = None,
    ) -> Node:
        """Add an item with *settings*, next to *other* when *place* names one."""
        self.check_settled()
        key = "" if name is None else str(self._key(name))
        node = _new_node(self, key, _annotated_kind(self.kind.item))
        if name is not None:
            self._free(key)
        at = {"first": 0, "last": len(self.held)}.get(place)
        if at is None:
            at = self.held.index(self.get(other)) + (place == "after")
        node.attached = False
        if isinstance(node, Section):
            if self.kind.name is not None:
                node.write(self.kind.name, key)
            node.write_all(settings)
        node.attached = True
        self.held.insert(at, node)
        self.turn_on()
        return node

    def remove(self, node: Node) -> None:
        """Take *node* out; a handle to it then refuses edits."""
        self.check_settled()
        self.held.remove(node)
        node.removed = True

    def turn_off(self) -> None:
        """Remove every item, and turn it off if it can be."""
        self.check_settled()
        self.start()
        for node in tuple(self.held):
            self.remove(node)

    @property
    def blank(self) -> bool:
        """Whether it holds no items."""
        return not self.held

    def plain(self) -> dict[str, object] | list[object] | None:
        """Its items, for the model that holds it to check; None when off."""
        self._check_placed()
        if not self.on:
            return None
        if self.kind.key is not None:
            return {node.name: node.plain() for node in self.stated}
        return [node.plain() for node in self.stated]

    @property
    def stated(self) -> list[Node]:
        """Its items, less any that a handle was made for and nothing was set on."""
        return [
            node
            for node in self.held
            if not (isinstance(node, Section) and node.implied and node.blank)
        ]

    @property
    def partly_read(self) -> bool:
        """Whether an item, or a setting in one, could not be read."""
        return bool(self.unread) or any(node.partly_read for node in self.held)


def _new_node(parent: Node, name: str, kind: _Kind, *, starts_on: bool = True) -> Node:
    match kind:
        case None:
            raise TypeError(f"{parent.where}: {name} is a plain value")
        case _ItemsKind():
            return Items(parent, name, starts_on, kind=kind)
        case _:
            return Section(parent, name, starts_on, model=kind)


def object_node(
    label: str, value: BaseModel, unread: Mapping[FieldPath, str] | None = None
) -> Section:
    """The settings of *value*, an object that errors name as *label*."""
    node = Section(None, label, model=type(value))
    refresh(node, value, unread)
    return node


def refresh(
    node: Section, value: BaseModel, unread: Mapping[FieldPath, str] | None = None
) -> None:
    """Hold *value* in *node*, an object, less what *unread* says was not read."""
    node.fill(value)
    for path, reason in (unread or {}).items():
        if path:
            _mark_unread(node, path, reason)
        else:
            node.lose(reason)
    node.known = frozenset(_problems(node))


def _mark_unread(node: Node, path: FieldPath, reason: str) -> None:
    """Note *reason* on the last node *path* reaches, by the next name in it."""
    name, *rest = path
    below = (
        node.nodes.get(name)
        if isinstance(node, Section)
        else next((item for item in node.held if item.name == name), None)
    )
    if below is None or not rest:
        node.unread[name] = reason
    else:
        _mark_unread(below, tuple(rest), reason)


def _problems(node: Section) -> list[str]:
    try:
        _ = node.model.model_validate(node.plain())
    except ValidationError as error:
        return [str(problem) for problem in validation_problems(error, None)]
    return []


def edited[M: BaseModel](node: Section, model: type[M]) -> M:
    """The settings of *node* as a *model*, which checks those that span several.

    What the model refuses only for want of a setting not read is let through.
    """
    if not node.partly_read:
        try:
            return model.model_validate(node.plain())
        except ValidationError as error:
            raise _refusal(node.name, error) from None
    if new := [p for p in _problems(node) if p not in node.known]:
        raise DraftError(f"{node.name}: {'; '.join(new)}")
    return model.model_construct(None, **_parts(node))


def unread_settings(value: BaseModel) -> tuple[str, ...]:
    """The settings of *value* it cannot do without that could not be read."""
    stated = dict(value)
    fields = type(value).model_fields.items()
    return tuple(n for n, info in fields if info.is_required() and n not in stated)


def _parts(section: Section) -> dict[str, object]:
    """The fields of *section*'s model, as built when some could not be read."""
    parts = dict(section.values)
    for name, node in section.nodes.items():
        parts[name] = (
            _partly_built(node)
            if node.on and node.partly_read
            else _checked(_field_type(section.model, name), node.plain(), node.where)
        )
    return parts


def _partly_built(node: Node) -> object:
    if isinstance(node, Section):
        return node.model.model_construct(None, **_parts(node))
    if node.kind.key is None:
        return tuple(_partly_built(item) for item in node.stated)
    return {item.name: _partly_built(item) for item in node.stated}


def as_section(node: Node) -> Section:
    """*node*, which is a section."""
    if isinstance(node, Section):
        return node
    raise TypeError(f"{node.where} holds items")


def as_items(node: Node | None) -> Items:
    """*node*, which holds items."""
    if isinstance(node, Items):
        return node
    raise TypeError(f"{node!r} holds no items")


def section_at(node: Node, path: FieldPath) -> Section:
    """The section at *path* under *node*."""
    return as_section(node_at(node, path))


def node_at(node: Node, path: FieldPath) -> Node:
    """The section or items at *path* under *node*."""
    for name in path:
        node = node.nodes[name] if isinstance(node, Section) else node.get(name)
    return node


def items_in(node: Node) -> Iterator[Node]:
    """Each item of *node*, in order."""
    items = as_items(node)
    items.check_settled()
    return iter(tuple(items.held))


def segment_node(top: Node, name: str) -> Section:
    """The segment *name* of an object, added blank when the object states none."""
    segments = as_items(node_at(top, ("segments",)))
    if name in segments.names:
        node = section_at(segments, (name,))
    else:
        node = as_section(segments.add(name, {}))
        node.implied = True
    node.pinned = True
    return node
