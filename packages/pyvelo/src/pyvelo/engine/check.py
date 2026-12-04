from collections.abc import Sequence
from dataclasses import dataclass
from typing import final

from pyvelo.engine.diff import (
    Add,
    Edit,
    Locator,
    Move,
    Remove,
    Replace,
    Set,
    diff,
    judge_each,
)
from pyvelo.engine.json import Absent, Json, same_json
from pyvelo.engine.normalize import is_owned, is_readded
from pyvelo.engine.pairing import key_of, value_at
from pyvelo.engine.paths import AtStep, FieldStep, Path
from pyvelo.engine.places import Place, Scope, object_children
from pyvelo.engine.schema import List, Object
from pyvelo.engine.secrets import masked
from pyvelo.engine.writing import document


@dataclass(frozen=True, slots=True)
class Checked:
    held: tuple[Edit, ...]
    left_out: tuple[Edit, ...]
    lost: tuple[Edit, ...]
    server: tuple[Edit, ...]

    @property
    def ok(self) -> bool:
        return not self.lost


def _prefix(outer: Path, inner: Path) -> bool:
    return inner.steps[: len(outer.steps)] == outer.steps


def _overlap(a: Path, b: Path) -> bool:
    return _prefix(a, b) or _prefix(b, a)


def _list_of(edit: Edit) -> Path | None:
    match edit:
        case Add():
            return edit.path
        case Move() | Remove():
            return Path(edit.path.steps[:-1])
        case _:
            return None


@final
class _Places:
    locator: Locator
    scope: Scope

    def __init__(self, root: Object, sent: Json, scope: Scope) -> None:
        self.locator = Locator(root, sent, scope)
        self.scope = scope

    def at(self, path: Path) -> Place | None:
        place = self.locator.place_at(path)
        if place is not None or not path.steps:
            return place
        step = path.steps[-1]
        parent = self.locator.place_at(Path(path.steps[:-1]))
        if parent is None or not isinstance(step, FieldStep):
            return None
        for _, child in object_children(parent, {step.wire: None}):
            return Place(path, child.node, child.field)
        return None

    def unkeyed(self, edit: Edit) -> Path | None:
        match edit:
            case Move() | Remove() if isinstance(edit.path.steps[-1], AtStep):
                return Path(edit.path.steps[:-1])
            case Add():
                place = self.locator.place_at(edit.path)
                if (
                    place is not None
                    and isinstance(place.node, List)
                    and key_of(place, edit.item, self.scope) is None
                ):
                    return edit.path
            case _:
                pass
        return None

    def alike(self, listing: Path, a: Json, b: Json) -> bool:
        if same_json(a, b):
            return True
        place = self.locator.place_at(listing)
        if place is None:
            return False
        found = key_of(place, a, self.scope)
        return found is not None and found == key_of(place, b, self.scope)

    def same_item(self, listing: Path, a: Edit, b: Edit) -> bool:
        if isinstance(a, Move) and isinstance(b, Move):
            return True
        if not isinstance(a, Add | Remove) or not isinstance(b, Add | Remove):
            return False
        if isinstance(a, Remove) and isinstance(b, Remove) and a.path == b.path:
            return True
        return self.alike(listing, a.item, b.item)

    def related(self, a: Edit, b: Edit) -> bool:
        listed_a, listed_b = _list_of(a), _list_of(b)
        if listed_a is None and listed_b is None:
            return _overlap(a.path, b.path)
        if listed_a is None:
            return _across(a, b)
        if listed_b is None:
            return _across(b, a)
        return listed_a == listed_b and self.same_item(listed_a, a, b)


def _shifted(edit: Edit, groups: set[Path]) -> Path | None:
    if not isinstance(edit, Set | Replace):
        return None
    return next(
        (
            group
            for group in groups
            if len(edit.path.steps) > len(group.steps)
            and _prefix(group, edit.path)
            and isinstance(edit.path.steps[len(group.steps)], AtStep)
        ),
        None,
    )


def _across(value: Edit, other: Edit) -> bool:
    if isinstance(other, Remove):
        return _overlap(value.path, other.path)
    return not isinstance(other, Move) and _prefix(value.path, other.path)


def _owns(places: _Places, root: Object, stored: Json, edit: Edit) -> bool:
    if not isinstance(edit, Set | Replace):
        return False
    place = places.at(edit.path)
    if place is None:
        return False
    now = value_at(root, stored, edit.path, scope=places.scope)
    if is_owned(place, places.scope):
        return isinstance(now, Absent) != isinstance(edit.after, Absent) or (
            not isinstance(now, Absent) and not same_json(now, edit.after)
        )
    return (
        isinstance(edit.after, Absent)
        and not isinstance(now, Absent)
        and is_readded(place, places.scope)
    )


def check(
    root: Object, edits: Sequence[Edit], sent: Json, stored: Json, scope: Scope
) -> Checked:
    places = _Places(root, sent, scope)
    unkeyed = [places.unkeyed(edit) for edit in edits]
    groups = {listing for listing in unkeyed if listing is not None}
    lists = [
        listing if listing is not None else _shifted(edit, groups)
        for edit, listing in zip(edits, unkeyed, strict=True)
    ]
    unplaced = frozenset(i for i, listing in enumerate(lists) if listing is not None)
    changes = diff(root, sent, stored, scope)
    held: list[Edit] = []
    left_out: list[Edit] = []
    lost: list[Edit] = []
    judged = judge_each(root, edits, stored, scope, unplaced)
    for edit, verdict, listing in zip(edits, judged, lists, strict=True):
        if listing is None:
            stands = verdict
        else:
            stands = not any(_overlap(listing, change.path) for change in changes)
        if not stands:
            lost.append(edit)
        elif _owns(places, root, stored, edit):
            left_out.append(edit)
        else:
            held.append(edit)
    server = tuple(
        change
        for change in changes
        if not any(
            _overlap(listing, change.path)
            if listing is not None
            else places.related(change, edit)
            for edit, listing in zip(edits, lists, strict=True)
        )
    )
    return Checked(tuple(held), tuple(left_out), tuple(lost), server)


def redo(root: Object, lost: Sequence[Edit], stored: Json, scope: Scope) -> Json:
    return masked(root, document(root, lost, stored, scope), scope)
