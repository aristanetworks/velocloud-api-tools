"""The one copy of the data a draft's handles edit.

Section: one model's settings; a section that can be off holds nothing while off.
Items: a list or map of sections, or of further items, in order.
Node: a section or items; a handle holds one, so it follows a rename.
Unread: a setting the engine cannot read; it is neither shown nor edited.
"""

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Literal, TypeIs, override

from pydantic import BaseModel

from pyvelo.core.narrowing import is_dict, is_list
from pyvelo.manage.bindings.unreadable_rules import UnreadableRule
from pyvelo.manage.draft.fields import (
    DraftError,
    FieldKind,
    ItemsKind,
    annotated_kind,
    check_value,
    code_text,
    kind_of,
    only_choices,
    part_adapter,
    some_of,
)
from pyvelo.manage.flatten import FieldPath, item_type, unwrap
from pyvelo.manage.model.common import NumberRange, names_of
from pyvelo.manage.model.service_group import IcmpMatch
from pyvelo.manage.read import field_adapter

type Node = Section | Items
type Settings = Mapping[str, object | Settings]
"""A new item's values by setting; None where the caller gave none."""
type Place = Literal["first", "last", "before", "after"]


def _is_settings(value: object) -> TypeIs[Settings]:
    return isinstance(value, Mapping)


def _is_listed(value: object) -> TypeIs[tuple[BaseModel, ...]]:
    return type(value) is tuple and all(isinstance(item, BaseModel) for item in value)


def _is_entries(value: object) -> TypeIs[tuple[object, ...]]:
    return type(value) is tuple


def _same(entry: object) -> object:
    """What two entries that mean the same share: host names ignore case."""
    return entry.lower() if isinstance(entry, str) else entry


def _text(entry: object) -> str:
    """*entry* of a list as a file writes it."""
    return entry.text if isinstance(entry, NumberRange | IcmpMatch) else str(entry)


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
        return self._named(self.path)

    def _named(self, path: FieldPath) -> str:
        top: _Node = self
        while top.parent is not None:
            top = top.parent
        if not path or not isinstance(top, Section):
            return top.name
        return f"{top.name}: {code_text(top.model, path)}"

    def where_of(self, name: str) -> str:
        """Where the setting or item *name* of it lies."""
        return self._named((*self.path, name))

    def check_held(self) -> None:
        """Refuse an edit or a read of what was removed or could not be read."""
        if self.removed:
            how = "removed from the draft" if self.parent else "deleted in this draft"
            raise DraftError(f"{self.where} was {how}")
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
            kind = kind_of(self.model, name)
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
        if name not in self.model.model_fields:
            known = names_of(self.model.model_fields)
            raise DraftError(f"{self.where} has no setting {name!r}; it has: {known}")
        checked = self._checked(name, value)
        if isinstance(self.parent, Items) and self.parent.kind.name == name:
            self.parent.rename(self, str(checked))
        self.values[name] = checked
        self.turn_on()

    def _checked(self, name: str, value: object) -> object:
        annotation = self.model.model_fields[name].annotation
        where = self.where_of(name)
        return check_value(field_adapter(self.model, name), value, where, annotation)

    def _held_entries(self, name: str) -> dict[object, object]:
        held = self.read(name)
        if not _is_entries(held):
            raise TypeError(f"{self.where_of(name)} holds no list")
        return {_same(entry): entry for entry in held}

    def _given_entries(self, name: str, value: object) -> dict[object, object]:
        if not (is_list(value) or _is_entries(value)):
            _ = self._checked(name, value)
            raise DraftError(f"{self.where_of(name)} takes a list, not {value!r}")
        entry = item_type(unwrap(self.model.model_fields[name].annotation)[0])
        adapter = part_adapter(entry)
        where = self.where_of(name)
        found = (
            check_value(adapter, each, f"{where}: {each!r}", entry) for each in value
        )
        return {_same(entry): entry for entry in found}

    def add_entries(self, given: Mapping[str, object]) -> None:
        """Add to the list of each setting what *given* has for it and it lacks."""
        self.check_held()
        both = dict[str, tuple[object, ...]]()
        for name, value in given.items():
            if added := self._given_entries(name, value):
                both[name] = tuple((added | self._held_entries(name)).values())
        for name, entries in both.items():
            self.write(name, entries)

    def remove_entries(self, given: Mapping[str, object]) -> None:
        """Take what *given* has for each setting off its list; each must be there."""
        self.check_held()
        left = dict[str, tuple[object, ...]]()
        for name, value in given.items():
            if not (gone := self._given_entries(name, value)):
                continue
            held = self._held_entries(name)
            if missing := [_text(e) for k, e in gone.items() if k not in held]:
                raise DraftError(
                    f"{self.where_of(name)} has no {some_of(missing)}; there is:"
                    f" {some_of([*map(_text, held.values())])}"
                )
            left[name] = tuple(e for k, e in held.items() if k not in gone)
        for name, entries in left.items():
            self.write(name, entries)

    def write_all(self, settings: Settings) -> None:
        """Set each of *settings* that has a value, nested ones in their section."""
        for name, value in settings.items():
            if value is None:
                continue
            if isinstance(node := self.nodes.get(name), Section):
                if not _is_settings(value):
                    raise DraftError(f"{node.where} takes settings, not {value!r}")
                node.write_all(value)
            else:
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
        nested = {name: node.plain() for name, node in self.nodes.items()}
        return {**only_choices(self.model), **self.values, **nested}

    @property
    def partly_read(self) -> bool:
        """Whether a setting anywhere in it could not be read."""
        unread = bool(self.unread) or self.lost is not None
        return unread or any(n.partly_read for n in self.nodes.values())


@dataclass(eq=False)
class Items(_Node):
    """A list or a map of sections, or of further items."""

    kind: ItemsKind = field(kw_only=True)
    held: list[Node] = field(default_factory=list["Node"], init=False)
    started: list[Node] | None = field(default=None, init=False)
    """The order before a swap that is not finished: an item then has no place."""
    unreadable: list[UnreadableRule] = field(
        default_factory=list[UnreadableRule], init=False
    )
    """The rules in it that could not be read and are not removed."""
    dropped: list[UnreadableRule] = field(
        default_factory=list[UnreadableRule], init=False
    )
    """The rules removed from it that could not be read."""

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
                node = _new_node(self, name, annotated_kind(self.kind.item))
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
        return check_value(part_adapter(self.kind.key), name, self.where, self.kind.key)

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
        node = _new_node(self, key, annotated_kind(self.kind.item))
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


def _new_node(
    parent: Node, name: str, kind: FieldKind, *, starts_on: bool = True
) -> Node:
    match kind:
        case None:
            raise TypeError(f"{parent.where}: {name} is a plain value")
        case ItemsKind():
            return Items(parent, name, starts_on, kind=kind)
        case _:
            return Section(parent, name, starts_on, model=kind)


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
