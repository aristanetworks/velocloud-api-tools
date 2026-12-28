"""What a caller edits a draft through: views onto the draft's one copy of the data.

An editor lists every name a class has after the dot. So a handle keeps its node
under a name with double underscores on both sides, which sorts with those every
object has, and the reading and writing are functions here rather than methods.
"""

from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Iterator, Mapping
from typing import Any, NamedTuple, override

from pyvelo.manage.draft.fields import DraftError
from pyvelo.manage.draft.groups import GroupUsers
from pyvelo.manage.draft.nodes import (
    Items,
    Node,
    Place,
    Section,
    Settings,
    as_items,
    items_in,
    node_at,
    section_at,
    segment_node,
)
from pyvelo.manage.draft.unreadable import UnreadableRuleHandle
from pyvelo.manage.model.common import GLOBAL_SEGMENT, ResourceKey


class GroupActions(NamedTuple):
    """What the handle of an object group asks of its draft."""

    find_users: Callable[[], Awaitable[GroupUsers]]
    delete: Callable[[], None]


class AddsGroups(ABC):
    """What adds an object group to a draft."""

    @abstractmethod
    def _group_actions(self, key: ResourceKey) -> GroupActions:
        """What the handle of the group *key* can ask."""

    @abstractmethod
    def _add_group(self, key: ResourceKey, settings: Settings) -> Node:
        """Add the new group *key* with *settings*."""


class Handle:
    """A view onto part of a draft; two views of one part see each other's edits."""

    __slots__: tuple[str, ...] = ("__node__",)

    __node__: Node

    def __init__(self, node: Node, /) -> None:
        """View *node*."""
        self.__node__ = node

    @override
    def __repr__(self) -> str:
        """Where it lies."""
        return f"<{self.__node__.where}>"

    @override
    def __eq__(self, other: object) -> bool:
        """Whether *other* views the same part."""
        return isinstance(other, Handle) and other.__node__ is self.__node__

    @override
    def __hash__(self) -> int:
        """The part viewed."""
        return id(self.__node__)


class SwitchedHandle(Handle):
    """A view onto settings that can be off as a whole."""

    __slots__: tuple[str, ...] = ()

    @property
    def is_on(self) -> bool:
        """Whether it is on; setting any of its values turns it on."""
        self.__node__.check_held()
        return self.__node__.on

    def turn_off(self) -> None:
        """Turn it off and drop its settings."""
        section_at(self.__node__, ()).turn_off()


class GroupHandle(Handle):
    """A view onto an object group."""

    __slots__: tuple[str, ...] = ("__actions__",)

    __actions__: GroupActions

    def __init__(self, node: Node, actions: GroupActions, /) -> None:
        """View *node*, whose draft offers *actions*."""
        super().__init__(node)
        self.__actions__ = actions

    async def used_by(self) -> GroupUsers:
        """Each rule that uses the group now, on every profile and edge.

        An edge that lists the group in no rule is not found; the VCO still refuses
        to delete the group then.
        """
        self.__node__.check_held()
        return await self.__actions__.find_users()

    def delete(self) -> None:
        """Delete the group; the plan refuses it while a rule still uses the group."""
        self.__node__.check_held()
        self.__actions__.delete()


class RuleHandle(Handle):
    """A view onto a rule in an ordered list."""

    __slots__: tuple[str, ...] = ()

    @property
    def position(self) -> int:
        """Where the rule is in the list, from 1; set it to move the rule.

        The rules between its old and new position shift to make room.
        """
        return _list_with(self).position(self.__node__)

    @position.setter
    def position(self, value: int) -> None:
        _list_with(self).move(self.__node__, value)


class _ItemsHandle[H: Handle](Handle):
    __slots__: tuple[str, ...] = ("__view__",)

    __view__: Callable[[Node], H]

    def __init__(self, node: Node, view: Callable[[Node], H], /) -> None:
        """View *node*, and each of its items with *view*."""
        super().__init__(node)
        self.__view__ = view

    def __len__(self) -> int:
        """How many there are."""
        return len(_items(self).names)


class NamedHandle[H: Handle, K](_ItemsHandle[H]):
    """A view onto items by name."""

    __slots__: tuple[str, ...] = ()

    def __getitem__(self, name: K) -> H:
        """The one named *name*."""
        return self.__view__(_items(self).get(name))

    def __contains__(self, name: K) -> bool:
        """Whether there is one named *name*."""
        return str(name) in _items(self).names

    def names(self) -> tuple[str, ...]:
        """The name of each, in order."""
        return _items(self).names


class RulesHandle[H: Handle](NamedHandle[H, str]):
    """A view onto rules, applied in order."""

    __slots__: tuple[str, ...] = ()

    def __iter__(self) -> Iterator[H]:
        """Each rule, in order."""
        return map(self.__view__, items_in(self.__node__))

    def __setitem__(self, name: str, rule: H) -> None:
        """Put *rule*, one of these, in the place of the one named *name*.

        Swap two in one statement: rules["a"], rules["b"] = rules["b"], rules["a"].
        """
        items = _items(self)
        items.put(items.slot(name), rule.__node__)

    def remove(self, name: str) -> None:
        """Remove the one named *name*."""
        _remove(self, name)

    @property
    def unreadable(self) -> tuple[UnreadableRuleHandle, ...]:
        """The rules that pyvelo cannot read; while there are any, none can be edited.

        Each can be removed: rules.unreadable[0].remove(). Two rules of one name also
        stop every edit and are not listed here: rename one in the VCO.
        """
        items = as_items(self.__node__)
        return tuple(UnreadableRuleHandle(items, rule) for rule in items.unreadable)


class _ByNameHandle[H: Handle, K](NamedHandle[H, K]):
    __slots__: tuple[str, ...] = ()

    def __iter__(self) -> Iterator[str]:
        """The name of each."""
        return iter(self.names())

    def items(self) -> list[tuple[str, H]]:
        """Each name with its item."""
        return [(n.name, self.__view__(n)) for n in items_in(self.__node__)]


class FixedHandle[H: Handle, K](_ByNameHandle[H, K]):
    """A view onto items whose names are fixed: none can be added or removed."""

    __slots__: tuple[str, ...] = ()


class MapHandle[H: Handle, K](_ByNameHandle[H, K]):
    """A view onto items by name, in no order that matters."""

    __slots__: tuple[str, ...] = ()

    def remove(self, name: K) -> None:
        """Remove the one named *name*."""
        _remove(self, name)


class ListHandle[H: Handle](_ItemsHandle[H]):
    """A view onto entries without names, in order."""

    __slots__: tuple[str, ...] = ()

    def __getitem__(self, position: int) -> H:
        """The one at *position*, from 0."""
        return self.__view__(_items(self).at(position))

    def __setitem__(self, position: int, entry: H) -> None:
        """Put *entry*, one of these, at *position*, as when swapping two."""
        _items(self).put(position, entry.__node__)

    def __iter__(self) -> Iterator[H]:
        """Each one, in order."""
        return map(self.__view__, items_in(self.__node__))

    def remove(self, position: int) -> None:
        """Remove the one at *position*, from 0."""
        items = _items(self)
        items.remove(items.at(position))


def _list_with(rule: Handle) -> Items:
    rule.__node__.check_held()
    return as_items(rule.__node__.parent)


def _items(handle: Handle) -> Items:
    items = as_items(handle.__node__)
    items.check_held()
    return items


def _remove(handle: Handle, name: object) -> None:
    items = _items(handle)
    items.remove(items.get(name))


# The setting's own model checked what is stored, so its property types it.
def read(handle: Handle, *path: str) -> Any:
    """The value of the setting at *path* under *handle*."""
    return section_at(handle.__node__, path[:-1]).read(path[-1])


def write(handle: Handle, value: object, *path: str) -> None:
    """Set the setting at *path* under *handle*."""
    section_at(handle.__node__, path[:-1]).write(path[-1], value)


def node_under(handle: Handle, *path: str) -> Node:
    """The node of what lies at *path* under *handle*."""
    return node_at(handle.__node__, path)


def add(
    handle: Handle,
    name: object,
    settings: Settings,
    place: Place = "last",
    other: str | None = None,
) -> Node:
    """Add an item to what *handle* views."""
    return _items(handle).add(name, settings, place, other)


def add_entries(handle: Handle, given: Mapping[str, object]) -> None:
    """Add entries to the lists of what *handle* views, by setting."""
    section_at(handle.__node__, ()).add_entries(given)


def remove_entries(handle: Handle, given: Mapping[str, object]) -> None:
    """Remove entries from the lists of what *handle* views, by setting."""
    section_at(handle.__node__, ()).remove_entries(given)


def segment_of(handle: Handle, name: str = GLOBAL_SEGMENT) -> Section:
    """The segment *name* of the object *handle* views."""
    if name != GLOBAL_SEGMENT:
        raise DraftError(
            f"segment {name!r}: only {GLOBAL_SEGMENT} can be edited in this version"
        )
    return segment_node(handle.__node__, name)
