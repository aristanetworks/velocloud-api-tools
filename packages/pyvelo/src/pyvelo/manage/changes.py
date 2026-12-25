"""The settings that a plan changes, and their text."""

from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from functools import partial
from itertools import chain
from typing import Final, NamedTuple, override

from pydantic import BaseModel

from pyvelo.core.json import ABSENT, Json, Value, is_dict, is_list
from pyvelo.manage.compare import FieldChange, FieldOutcome
from pyvelo.manage.flatten import FieldPath, is_model, render_bare, shape_of
from pyvelo.manage.listed import entry_lines, move_lines, moved, place
from pyvelo.manage.model import RESOURCES, ResourceKey
from pyvelo.manage.model.profile import LIFTED
from pyvelo.manage.model_path import (
    is_member,
    is_ordered,
    is_unordered,
    item_model,
    known_steps,
)

_LIFTED: Final = frozenset(chain.from_iterable(LIFTED.values()))


class Wording(NamedTuple):
    """How a caller's settings are written: as in the files, or as in code."""

    setting: Callable[[ResourceKey, FieldPath], str]
    whole_order: str
    """Where the caller finds an order too long to list."""
    whole_list: str
    """Where the caller finds a list too long to list."""


@dataclass(frozen=True)
class Change:
    """One setting that changes: where, and its value before and after."""

    object: str
    """The object, such as profile Branch."""
    setting: str
    """The setting, as the caller writes it: bgp.local_as."""
    before: Value
    """The VCO's value; ABSENT when it has none."""
    after: Value
    """The new value; ABSENT when it is removed."""

    @override
    def __str__(self) -> str:
        """One line: + for added, - for removed, ~ for changed."""
        if self.before is ABSENT:
            return f"+ {self.setting}: {_shown(self.after)}"
        if self.after is ABSENT:
            return f"- {self.setting} (was {_shown(self.before)})"
        return f"~ {self.setting}: {_shown(self.before)} -> {_shown(self.after)}"


@dataclass(frozen=True)
class AddedItem(Change):
    """An item added to a list where the order counts."""

    place: str
    """Where it goes: first, or after another."""

    @override
    def __str__(self) -> str:
        """One line, with its place."""
        return f"+ {self.setting}, {self.place}: {_shown(self.after)}"


CREATED: Final = "+ created"
DELETED: Final = "- deleted"


@dataclass(frozen=True)
class WholeObject(Change):
    """An object created or deleted, by its name; its settings follow as changes."""

    @override
    def __str__(self) -> str:
        """Which of the two."""
        return CREATED if self.before is ABSENT else DELETED


@dataclass(frozen=True)
class MemberChange(Change):
    """A member of a list whose order does not count, added or removed."""

    @override
    def __str__(self) -> str:
        """One line: the list, then the member."""
        if self.before is ABSENT:
            return f"+ {self.setting}: {_shown(self.after)}"
        return f"- {self.setting}: {_shown(self.before)}"


@dataclass(frozen=True)
class OrderChange(Change):
    """Items of a list in another order: the names before and after."""

    item: Callable[[str], str] = field(compare=False, repr=False)
    """Writes the setting of the item of a name."""
    whole: str = field(repr=False)
    """Where the whole order is."""

    @override
    def __str__(self) -> str:
        """A line per item, or block of them, that moved."""
        return "\n".join(
            move_lines(
                self.setting,
                names_in(self.before),
                names_in(self.after),
                item=self.item,
                whole=self.whole,
            )
        )


@dataclass(frozen=True)
class EntriesChange(Change):
    """A list of entries without names: all of them before and after."""

    whole: str = field(repr=False)
    """Where the whole list is."""

    @override
    def __str__(self) -> str:
        """A line per entry removed or added."""
        before = self.before if is_list(self.before) else []
        after = self.after if is_list(self.after) else []
        return "\n".join(
            entry_lines(self.setting, before, after, _shown, whole=self.whole)
        )


def names_in(value: Value) -> list[str]:
    """The names an ordered list's *value* holds; none when it is absent."""
    return [str(name) for name in value] if is_list(value) else []


def change_lines(changes: Collection[Change]) -> list[str]:
    """*changes* as text, under the object each is of."""
    lines: list[str] = []
    for name in dict.fromkeys(change.object for change in changes):
        of_object = (change for change in changes if change.object == name)
        lines += headed(name, text_lines(of_object))
    return lines


def text_lines(changes: Iterable[Change]) -> list[str]:
    """The lines of each of *changes*; one may take several."""
    return [line for change in changes for line in str(change).splitlines()]


def headed(heading: str, lines: Iterable[str]) -> list[str]:
    """*heading*, then *lines* under it."""
    return [heading, *indented(lines)]


def indented(lines: Iterable[str]) -> list[str]:
    """*lines* under a heading."""
    return [f"  {line}" for line in lines]


def _stated(item: Mapping[str, Json]) -> dict[str, Json]:
    return {
        name: value
        for name, value in _lifted(item)
        if name != "name" and value not in (None, [], {})
    }


def _shown(value: Value) -> str:
    if is_dict(value):
        return ", ".join(f"{n} {_grouped(v)}" for n, v in _stated(value).items())
    if is_list(value) and not any(is_dict(i) or is_list(i) for i in value):
        return ", ".join(map(render_bare, value)) or "(none)"
    return render_bare(value)


def _grouped(value: Json) -> str:
    """*value* beside other settings: in brackets when it is several of its own."""
    if is_dict(value):
        several = len(_stated(value)) > 1
    else:
        several = is_list(value) and len(value) > 1
    return f"({_shown(value)})" if several else _shown(value)


def _lifted(item: Mapping[str, Json]) -> Iterator[tuple[str, Json]]:
    """Each setting of *item* by name, then those of a rule's match and action."""
    lifted = {n: v for n, v in item.items() if n in _LIFTED and is_dict(v)}
    yield from ((name, value) for name, value in item.items() if name not in lifted)
    for settings in lifted.values():
        yield from settings.items()


def _settings(
    item: Mapping[str, Json], model: type[BaseModel] | None
) -> Iterator[tuple[FieldPath, Json]]:
    """Each setting of *item*, a *model*, with those of the settings nested in it."""
    for name, value in item.items():
        info = None if model is None else model.model_fields.get(name)
        core = None if info is None else shape_of(info.annotation, info.metadata)[0]
        if is_model(core) and is_dict(value):
            yield from (((name, *path), v) for path, v in _settings(value, core))
        else:
            yield (name,), value


def _differing(
    before: Value, after: Value, model: type[BaseModel] | None
) -> Iterator[tuple[FieldPath, Value, Value]]:
    """The settings that differ between two forms of an item, or the whole values."""
    if not (is_dict(before) and is_dict(after)):
        yield (), before, after
        return
    old, new = (dict(_settings(item, model)) for item in (before, after))
    for path in dict.fromkeys([*old, *new]):
        was, now = (_or_absent(settings.get(path)) for settings in (old, new))
        if was != now:
            yield path, was, now


def _or_absent(value: Json) -> Value:
    return ABSENT if value is None else value


def _has_entries(value: Value) -> bool:
    return is_list(value) and any(is_dict(entry) for entry in value)


def _item_setting(
    wording: Wording, key: ResourceKey, path: FieldPath, name: str
) -> str:
    return wording.setting(key, (*path, name))


def _annotated(model: type[BaseModel], name: str) -> tuple[object, list[object]]:
    info = model.model_fields[name]
    return info.annotation, list(info.metadata)


def changes_of(
    key: ResourceKey, label: str, found: Iterable[FieldChange], wording: Wording
) -> Iterator[Change]:
    """What *found*, the changes of *key*, writes: one per setting, item or order.

    *label* names the object, and *wording* writes each setting.
    """
    applied = [change for change in found if change.outcome is FieldOutcome.APPLY]
    model = RESOURCES[key.kind]
    orders = {c.path: names_in(c.desired) for c in applied if is_ordered(model, c.path)}
    for change in applied:
        path, before, after = change.path, change.observed, change.desired
        setting = wording.setting(key, path)
        if path in orders:
            if moved(names_in(before), names_in(after)):
                named = partial(_item_setting, wording, key, path)
                yield OrderChange(
                    label, setting, before, after, named, wording.whole_order
                )
        elif is_member(model, path):
            old, new = (ABSENT if v is ABSENT else path[-1] for v in (before, after))
            yield MemberChange(label, wording.setting(key, path[:-1]), old, new)
        elif len(path) == 1 and is_unordered(*_annotated(model, path[0])):
            old, new = (v if is_list(v) else [] for v in (before, after))
            yield from (
                MemberChange(label, setting, e, ABSENT) for e in old if e not in new
            )
            yield from (
                MemberChange(label, setting, ABSENT, e) for e in new if e not in old
            )
        elif before is ABSENT and (names := orders.get(path[:-1])):
            at = place(names, names.index(path[-1]) + 1)
            yield AddedItem(label, setting, before, after, at)
        elif _has_entries(before) or _has_entries(after):
            yield EntriesChange(label, setting, before, after, wording.whole_list)
        elif {} not in (before, after):
            item = item_model(known_steps(model, path))
            for part, was, now in _differing(before, after, item):
                yield Change(label, wording.setting(key, (*path, *part)), was, now)
